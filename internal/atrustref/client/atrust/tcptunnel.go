package atrust

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
	"uneasyconnect/internal/atrustspa"

	"uneasyconnect/internal/atrustref/client"
	"uneasyconnect/internal/atrustref/internal/ipresource"
	"uneasyconnect/internal/atrustref/log"
	"uneasyconnect/internal/atrustref/resolve"
)

type tcpTunnelConn struct {
	tlsConn net.Conn
	reader  *bufio.Reader
	readMu  sync.Mutex
	writeMu sync.Mutex
	readBuf []byte
	reuse   bool
	raw     bool

	writeClosed   bool
	closeWriteErr error
	closeOnce     sync.Once
	closeErr      error
	onClose       func()
	closed        chan struct{}
}

const tcpTunnelHandshakeTimeout = 18 * time.Second

func tcpTunnelHandshakeDeadline(ctx context.Context, now time.Time) time.Time {
	deadline := now.Add(tcpTunnelHandshakeTimeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		return ctxDeadline
	}
	return deadline
}

func readTCPProtocolResponse(reader *bufio.Reader) (string, error) {
	lengthBytes := make([]byte, 2)
	if _, err := io.ReadFull(reader, lengthBytes); err != nil {
		return "", err
	}
	data := make([]byte, binary.BigEndian.Uint16(lengthBytes))
	if _, err := io.ReadFull(reader, data); err != nil {
		return "", err
	}
	return string(data), nil
}

type tcpTunnelAuthResponse struct {
	Code    int64  `json:"code"`
	Message string `json:"message"`
}

type tcpTunnelProcess struct {
	Name             string `json:"name"`
	DigitalSignature string `json:"digital_signature"`
	Platform         string `json:"platform"`
	Fingerprint      string `json:"fingerprint"`
	Description      string `json:"description"`
	Path             string `json:"path"`
	Version          string `json:"version"`
	SecurityEnv      string `json:"security_env"`
}

type tcpTunnelAuthRequest struct {
	SID           string `json:"sid"`
	AppID         string `json:"appId"`
	URL           string `json:"url"`
	DeviceID      string `json:"deviceId"`
	ConnectionID  string `json:"connectionId"`
	ProcHash      string `json:"procHash"`
	UserName      string `json:"userName"`
	RCAppliedInfo int    `json:"rcAppliedInfo"`
	Lang          string `json:"lang"`
	DestAddr      string `json:"destAddr"`
	DestIP        string `json:"destIP,omitempty"`
	Env           struct {
		Application struct {
			Runtime struct {
				Process        tcpTunnelProcess `json:"process"`
				ProcessTrusted string           `json:"process_trusted"`
			} `json:"runtime"`
		} `json:"application"`
	} `json:"env"`
	XRequestSig string `json:"xRequestSig"`
}

func marshalTCPTunnelAuthRequest(request tcpTunnelAuthRequest, signKey []byte) ([]byte, error) {
	unsigned, err := json.Marshal(request)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal tcp tunnel auth request: %w", err)
	}
	request.XRequestSig = calcXRequestSig(signKey, unsigned)
	signed, err := json.Marshal(request)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal signed tcp tunnel auth request: %w", err)
	}
	return signed, nil
}

func encodeTCPTunnelAuthLength(length int) ([2]byte, error) {
	var encoded [2]byte
	if length > 0xFFFF {
		return encoded, fmt.Errorf("tcp tunnel auth request too large: %d bytes", length)
	}
	binary.BigEndian.PutUint16(encoded[:], uint16(length))
	return encoded, nil
}

func writeTCPTunnelHandshakeMessage(writer io.Writer, data []byte) error {
	n, err := writer.Write(data)
	if err != nil {
		return err
	}
	if n != len(data) {
		return io.ErrShortWrite
	}
	return nil
}

func writeTCPTunnelInitialMessages(writer io.Writer, initMsg, destMsg []byte) error {
	message := make([]byte, 0, len(initMsg)+len(destMsg))
	message = append(message, initMsg...)
	message = append(message, destMsg...)
	if err := writeTCPTunnelHandshakeMessage(writer, message); err != nil {
		return fmt.Errorf("failed to send tcp tunnel handshake: %w", err)
	}
	return nil
}

func encodeTCPTunnelDestination(host string, port int, zeroRTT bool) ([]byte, error) {
	rsv := byte(0)
	if zeroRTT {
		rsv = 1
	}
	msg := []byte{0x05, 0x01, rsv}
	if ip := net.ParseIP(host); ip != nil {
		if ipv4 := ip.To4(); ipv4 != nil {
			msg = append(msg, 0x01)
			msg = append(msg, ipv4...)
		} else {
			msg = append(msg, 0x04)
			msg = append(msg, ip.To16()...)
		}
	} else {
		msg = append(msg, 0x03, byte(len(host)))
		msg = append(msg, host...)
	}
	return binary.BigEndian.AppendUint16(msg, uint16(port)), nil
}

func parseTCPTunnelAuthResponse(data string) error {
	var response tcpTunnelAuthResponse
	if err := json.Unmarshal([]byte(data), &response); err != nil {
		return fmt.Errorf("failed to parse tcp tunnel auth response: %w", err)
	}
	if response.Code != 0 {
		return fmt.Errorf("tcp tunnel authentication failed (code %d): %s", response.Code, response.Message)
	}
	return nil
}

func readSOCKS5ConnectReply(reader *bufio.Reader) (status byte, reuse bool, err error) {
	header := make([]byte, 4)
	if _, err := io.ReadFull(reader, header); err != nil {
		return 0, false, fmt.Errorf("failed to read tcp tunnel connect reply: %w", err)
	}
	if header[0] != 0x05 {
		return 0, false, fmt.Errorf("unexpected tcp tunnel connect version: 0x%02X", header[0])
	}
	if header[1] != 0x00 {
		return header[1], false, nil
	}
	var addressLength int
	switch header[3] {
	case 0x01:
		addressLength = net.IPv4len
	case 0x04:
		addressLength = net.IPv6len
	default:
		return 0, false, fmt.Errorf("unexpected tcp tunnel bind address type: 0x%02X", header[3])
	}
	if _, err := io.CopyN(io.Discard, reader, int64(addressLength+2)); err != nil {
		return 0, false, fmt.Errorf("failed to read tcp tunnel bind address: %w", err)
	}
	return 0, header[2] == 0x01, nil
}

func waitForTCPConnect(ctx context.Context, conn net.Conn, reader *bufio.Reader) (err error) {
	_, err = waitForTCPConnectReply(ctx, conn, reader)
	return err
}

func waitForTCPConnectReply(ctx context.Context, conn net.Conn, reader *bufio.Reader) (reuse bool, err error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}

	cancelDone := make(chan struct{})
	stopCancel := context.AfterFunc(ctx, func() {
		defer close(cancelDone)
		_ = conn.Close()
	})
	defer func() {
		if !stopCancel() {
			<-cancelDone
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			err = ctxErr
		}
	}()

	serverHello := make([]byte, 2)
	if _, err := io.ReadFull(reader, serverHello); err != nil {
		return false, lineFailure(fmt.Errorf("failed to read tcp tunnel server hello: %w", err))
	}
	if log.DebugEnabled() {
		log.DebugPrintf("Received server hello: %02X %02X", serverHello[0], serverHello[1])
	}
	if serverHello[0] != 0x05 || serverHello[1] != 0x81 {
		return false, lineFailure(fmt.Errorf("unexpected tcp tunnel server hello: %02X %02X", serverHello[0], serverHello[1]))
	}

	authHeader := make([]byte, 2)
	if _, err := io.ReadFull(reader, authHeader); err != nil {
		return false, lineFailure(fmt.Errorf("failed to read tcp tunnel auth response: %w", err))
	}
	if authHeader[0] != 0x53 || authHeader[1] != 0x00 {
		return false, fmt.Errorf("unexpected tcp tunnel auth response: %02X %02X", authHeader[0], authHeader[1])
	}
	response, err := readTCPProtocolResponse(reader)
	if err != nil {
		return false, lineFailure(fmt.Errorf("failed to read tcp tunnel protocol response: %w", err))
	}
	log.DebugPrint("Received protocol response:")
	log.DebugDumpHex([]byte(response))
	if err := parseTCPTunnelAuthResponse(response); err != nil {
		return false, err
	}

	status, reuse, err := readSOCKS5ConnectReply(reader)
	if err != nil {
		return false, err
	}
	if log.DebugEnabled() {
		log.DebugPrintf("Received TCP connect status: 0x%02X", status)
	}

	switch status {
	case 0x00:
		return reuse, nil
	case 0x01:
		return false, fmt.Errorf("tcp tunnel server failure")
	case 0x02:
		return false, fmt.Errorf("tcp tunnel connection not allowed")
	case 0x03:
		return false, fmt.Errorf("network is unreachable")
	case 0x04:
		return false, fmt.Errorf("host is unreachable")
	case 0x05:
		return false, fmt.Errorf("connection refused")
	case 0x06:
		return false, fmt.Errorf("tcp tunnel TTL expired")
	case 0x07:
		return false, fmt.Errorf("tcp tunnel command not supported")
	case 0x08:
		return false, fmt.Errorf("tcp tunnel address type not supported")
	default:
		return false, fmt.Errorf("tcp tunnel connect failed with status 0x%02X", status)
	}
}

func (c *tcpTunnelConn) Read(b []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	if len(b) == 0 {
		return 0, nil
	}
	if c.raw {
		n, err := c.reader.Read(b)
		if n > 0 {
			log.DebugPrintf("TCP tunnel received %d raw bytes", n)
			log.DebugDumpHex(b[:n])
		}
		if err != nil {
			log.DebugPrintf("TCP tunnel raw read ended after %d bytes: %v", n, err)
		}
		return n, err
	}
	if len(c.readBuf) > 0 {
		n := copy(b, c.readBuf)
		c.readBuf = c.readBuf[n:]
		return n, nil
	}

	for {
		var header [4]byte
		if _, err := io.ReadFull(c.reader, header[:]); err != nil {
			log.DebugPrintf("TCP tunnel read ended: %v", err)
			return 0, err
		}
		switch {
		case header[0] == 0x01 && header[1] == 0x00:
			length := int(binary.BigEndian.Uint16(header[2:]))
			if length == 0 {
				continue
			}
			if length <= len(b) {
				if _, err := io.ReadFull(c.reader, b[:length]); err != nil {
					return 0, err
				}
				log.DebugPrintf("TCP tunnel received %d bytes", length)
				log.DebugDumpHex(b[:length])
				return length, nil
			}

			payload := make([]byte, length)
			if _, err := io.ReadFull(c.reader, payload); err != nil {
				return 0, err
			}
			log.DebugPrintf("TCP tunnel received %d bytes", length)
			log.DebugDumpHex(payload)
			n := copy(b, payload)
			c.readBuf = payload[n:]
			return n, nil
		case header[0] == 0x01 && header[1] == 0x01:
			log.DebugPrint("TCP tunnel closed by server")
			return 0, io.EOF
		default:
			return 0, fmt.Errorf("unexpected TCP tunnel data frame header: % x", header)
		}
	}
}

func (c *tcpTunnelConn) Write(b []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if c.writeClosed {
		return 0, net.ErrClosed
	}
	if len(b) == 0 {
		return 0, nil
	}
	if c.raw {
		n, err := c.tlsConn.Write(b)
		if n > 0 {
			log.DebugPrintf("TCP tunnel sent %d raw bytes", n)
			log.DebugDumpHex(b[:n])
		}
		if err != nil {
			log.DebugPrintf("TCP tunnel raw write failed after %d bytes: %v", n, err)
		} else if n != len(b) {
			log.DebugPrintf("TCP tunnel raw write was short: sent %d of %d bytes", n, len(b))
		}
		return n, err
	}

	written := 0
	for written < len(b) {
		chunkSize := min(len(b)-written, 0xFFFF)
		chunk := b[written : written+chunkSize]
		frame := make([]byte, 4+chunkSize)
		frame[0] = 0x01
		binary.BigEndian.PutUint16(frame[2:4], uint16(chunkSize))
		copy(frame[4:], chunk)
		if err := writeTCPTunnelHandshakeMessage(c.tlsConn, frame); err != nil {
			log.DebugPrintf("TCP tunnel write failed after %d bytes: %v", written, err)
			return written, err
		}
		written += chunkSize
	}
	log.DebugPrintf("TCP tunnel sent %d bytes", written)
	log.DebugDumpHex(b)
	return written, nil
}

func (c *tcpTunnelConn) Close() error {
	c.closeOnce.Do(func() {
		if c.closed != nil {
			close(c.closed)
		}
		if c.onClose != nil {
			c.onClose()
		}
		// A blocked Write or CloseWrite owns writeMu. Even tls.Conn.Close
		// can wait for a concurrent TLS close_notify, so abort at the socket.
		transport := c.tlsConn
		if conn, ok := transport.(atrustspa.Conn); ok {
			transport = conn.NetConn()
		}
		if !c.writeMu.TryLock() {
			c.closeErr = transport.Close()
			return
		}
		defer c.writeMu.Unlock()

		// Preserve the normal close frame and TLS shutdown, but don't let
		// either block a disconnect if the peer has stopped reading.
		timer := time.AfterFunc(100*time.Millisecond, func() { transport.Close() })
		defer timer.Stop()
		c.closeErr = c.closeWriteLocked()
		if err := c.tlsConn.Close(); c.closeErr == nil {
			c.closeErr = err
		}
	})
	return c.closeErr
}

func (c *tcpTunnelConn) CloseRead() error {
	if conn, ok := c.tlsConn.(interface{ CloseRead() error }); ok {
		return conn.CloseRead()
	}
	return nil
}

func (c *tcpTunnelConn) CloseWrite() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.closeWriteLocked()
}

func (c *tcpTunnelConn) closeWriteLocked() error {
	if c.writeClosed {
		return c.closeWriteErr
	}
	c.writeClosed = true
	if c.reuse {
		c.closeWriteErr = writeTCPTunnelHandshakeMessage(c.tlsConn, []byte{0x01, 0x01, 0x00, 0x00})
	} else if conn, ok := c.tlsConn.(interface{ CloseWrite() error }); ok {
		c.closeWriteErr = conn.CloseWrite()
	}
	return c.closeWriteErr
}

func (c *tcpTunnelConn) LocalAddr() net.Addr {
	return c.tlsConn.LocalAddr()
}

func (c *tcpTunnelConn) RemoteAddr() net.Addr {
	return c.tlsConn.RemoteAddr()
}

func (c *tcpTunnelConn) SetDeadline(t time.Time) error {
	return c.tlsConn.SetDeadline(t)
}

func (c *tcpTunnelConn) SetReadDeadline(t time.Time) error {
	return c.tlsConn.SetReadDeadline(t)
}

func (c *tcpTunnelConn) SetWriteDeadline(t time.Time) error {
	return c.tlsConn.SetWriteDeadline(t)
}

func randUint64() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return fmt.Sprint(binary.BigEndian.Uint64(b[:]))
}

func calcXRequestSig(key []byte, data []byte) string {
	h := hmac.New(sha256.New, key)
	h.Write(data)
	sum := h.Sum(nil)
	return strings.ToUpper(hex.EncodeToString(sum))
}

// HasL3TCP applies the same protocol, range and port checks as packet writes.
func (c *Client) HasL3TCP(ip net.IP, port int) bool {
	rule, ok := matchL3IPResource(c.resourceIndex, ip, "tcp", port)
	dst, valid := netip.AddrFromSlice(ip.To4())
	return ok && valid && rule.AppID != "" && !c.Excluded(rule.AppID, "", dst, "tcp", port)
}

func matchTCPIPResource(index *ipresource.Index, addr *net.TCPAddr, ignoreTCPPrefL3 bool) (client.IPResource, bool) {
	if resource, ok := index.MatchLastWhere(addr.IP, "tcp", addr.Port, func(resource client.IPResource) bool {
		return !resource.EnableTCPPrefL3
	}); ok {
		return resource, true
	}
	if ignoreTCPPrefL3 {
		return index.MatchLast(addr.IP, "tcp", addr.Port)
	}
	return client.IPResource{}, false
}

func tcpTunnelAuthDestinations(realDstHost string, port int, domain string, addrPretend bool) (destAddr, destIP string) {
	destAddr = net.JoinHostPort(realDstHost, strconv.Itoa(port))
	if !addrPretend && domain != "" {
		destAddr = net.JoinHostPort(domain, strconv.Itoa(port))
		destIP = realDstHost
	}
	return destAddr, destIP
}

func tcpTunnelRealDstHost(addr *net.TCPAddr, domain string, addrPretend bool) string {
	if addrPretend && domain != "" {
		return domain
	}
	return addr.IP.String()
}

func (c *Client) DialTCP(ctx context.Context, addr *net.TCPAddr) (net.Conn, error) {
	sid, signKeyBytes, err := c.tunnelSession()
	if err != nil {
		return nil, err
	}
	appID := ""
	nodeGroupID := ""
	domain := ""
	host, _ := ctx.Value(resolve.ContextKeyResolveHost).(string)
	addrPretend := true
	ignoreTCPPrefL3 := resolve.IgnoreTCPPrefL3(ctx)
	if resource, ok := ctx.Value(resolve.ContextKeyDomainResource).(client.DomainResource); ok {
		if resource.EnableTCPPrefL3 && !ignoreTCPPrefL3 {
			return nil, fmt.Errorf("host:%s port:%d prefers L3 tunnel: %w", addr.IP, addr.Port, client.ErrResourceNotFound)
		}
		appID = resource.AppID
		nodeGroupID = resource.NodeGroupID
		domain = host
		addrPretend = resource.AddrPretend
	}
	if appID == "" {
		resource, ok := matchTCPIPResource(c.resourceIndex, addr, ignoreTCPPrefL3)
		if ok {
			appID = resource.AppID
			nodeGroupID = resource.NodeGroupID
			domain = ""
		}
	}
	if appID == "" {
		return nil, fmt.Errorf("host:%s port:%d is not resource: %w", addr.IP, addr.Port, client.ErrResourceNotFound)
	}
	dst, _ := netip.AddrFromSlice(addr.IP.To4())
	if domain != "" && addrPretend {
		dst = netip.Addr{}
	}
	if c.Excluded(appID, host, dst, "tcp", addr.Port) {
		return nil, client.ErrResourceExcluded
	}

	procName := "google-chrome-stable"
	procPath := "/usr/bin/google-chrome-stable"
	if addr.Port == 22 {
		procName = "ssh"
		procPath = "/usr/bin/ssh"
	}
	procHash := fmt.Sprintf("%X", sha256.Sum256([]byte(procPath)))

	realDstHost := tcpTunnelRealDstHost(addr, domain, addrPretend)
	destAddr, destIP := tcpTunnelAuthDestinations(realDstHost, addr.Port, domain, addrPretend)

	authRequest := tcpTunnelAuthRequest{
		SID:          sid,
		AppID:        appID,
		URL:          "tcp://" + destAddr,
		DeviceID:     c.DeviceID,
		ConnectionID: c.ConnectionID,
		ProcHash:     procHash,
		UserName:     c.Username,
		Lang:         "en-US",
		DestAddr:     destAddr,
		DestIP:       destIP,
		XRequestSig:  "",
	}
	authRequest.Env.Application.Runtime.Process = tcpTunnelProcess{
		Name:             procName,
		DigitalSignature: "TrustAppClosed",
		Platform:         "Linux",
		Fingerprint:      procHash,
		Description:      "TrustAppClosed",
		Path:             procPath,
		Version:          "TrustAppClosed",
		SecurityEnv:      "normal",
	}
	authRequest.Env.Application.Runtime.ProcessTrusted = "TRUSTED"
	msgBytes, err := marshalTCPTunnelAuthRequest(authRequest, signKeyBytes)
	if err != nil {
		return nil, err
	}
	lenBytes, err := encodeTCPTunnelAuthLength(len(msgBytes))
	if err != nil {
		return nil, err
	}
	initHeader := []byte{0x05, 0x01, 0x81, 0x53, 0x03}
	initMsg := append(initHeader, lenBytes[:]...)
	initMsg = append(initMsg, msgBytes...)
	destMsg, err := encodeTCPTunnelDestination(realDstHost, addr.Port, c.tcpTunnelZeroRTT)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(c.lifecycleCtx, cancel)
	defer stop()
	return withNode(ctx, c, nodeGroupID, func(line nodeLine) (net.Conn, error) {
		dialCtx, cancelDial := context.WithTimeout(ctx, tcpTunnelHandshakeTimeout)
		defer cancelDial()
		conn, err := c.dialNode(dialCtx, line)
		if err != nil {
			return nil, err
		}
		if err = conn.SetDeadline(tcpTunnelHandshakeDeadline(ctx, time.Now())); err != nil {
			conn.Close()
			return nil, err
		}
		stopWrite := context.AfterFunc(dialCtx, func() { _ = conn.NetConn().Close() })
		writeErr := writeTCPTunnelInitialMessages(conn, initMsg, destMsg)
		if !stopWrite() {
			_ = conn.Close()
			return nil, dialCtx.Err()
		}
		if writeErr != nil {
			_ = conn.Close()
			return nil, lineFailure(writeErr)
		}
		log.DebugDumpHex(initMsg)
		log.DebugDumpHex(destMsg)

		tunnelConn := &tcpTunnelConn{
			tlsConn: conn,
			closed:  make(chan struct{}),
			reader:  bufio.NewReader(conn),
			raw:     !c.tcpTunnelZeroRTT,
		}
		reuse, waitErr := waitForTCPConnectReply(ctx, conn, tunnelConn.reader)
		clearDeadlineErr := conn.SetDeadline(time.Time{})
		if waitErr != nil {
			_ = conn.Close()
			return nil, waitErr
		}
		if clearDeadlineErr != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("failed to clear tcp tunnel handshake timeout: %w", clearDeadlineErr)
		}
		tunnelConn.reuse = c.tcpTunnelZeroRTT && reuse
		if err := c.route(nodeGroupID).track(line, tunnelConn); err != nil {
			conn.Close()
			return nil, err
		}
		return tunnelConn, nil
	})
}

// TCPResourceKnown includes denied ports on known domains and excluded
// IP rules. A WEB grant must not turn a tunnel denial into a direct dial.
func (c *Client) TCPResourceKnown() func(string, uint16) bool {
	rules, index := c.domainResources, c.resourceIndex
	return func(host string, port uint16) bool {
		if ip, err := netip.ParseAddr(host); err == nil {
			_, known := index.Match(ip.AsSlice(), "tcp", int(port))
			return known
		}
		_, known := rules.Select(host, "tcp", int(port))
		return known
	}
}

// TCPMatcher mirrors the short-tunnel and L3 selection order without opening
// either channel, resolving a name or advancing a round-robin mapping.
func (c *Client) TCPMatcher() func(string, uint16) bool {
	policy := &Client{resourceIndex: c.resourceIndex, domainResources: c.domainResources, exclusions: c.exclusions}
	return func(host string, port uint16) bool {
		n := int(port)
		if ip, err := netip.ParseAddr(host); err == nil {
			if !ip.Is4() {
				return false
			}
			addr := &net.TCPAddr{IP: ip.AsSlice(), Port: n}
			rule, ok := matchTCPIPResource(policy.resourceIndex, addr, false)
			if ok && rule.AppID != "" {
				return !policy.Excluded(rule.AppID, "", ip, "tcp", n)
			}
			return policy.HasL3TCP(addr.IP, n)
		}
		rule, known := policy.domainResources.Select(host, "tcp", n)
		return known && rule.AppID != "" && !policy.Excluded(rule.AppID, host, netip.Addr{}, "tcp", n)
	}
}
