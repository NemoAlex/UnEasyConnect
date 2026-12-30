package easyconnect

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"

	diag "uneasyconnect/internal/diagnostic"
	"uneasyconnect/internal/protocol"
	"uneasyconnect/internal/resourceinfo"
)

// Legacy data-channel handshake follows zju-connect's documented L3IP wire
// format. HTTPS authentication retains its separate modern TLS configuration.
func (c *Client) tunnelTLS(ctx context.Context) (*utls.UConn, error) {
	return c.channelTLS(ctx, "L3IP")
}

// TimeQuery and L3IP use the same TLS profile and gateway trust policy.
// The gateway dispatches the connection by the ClientHello session ID.
func (c *Client) channelTLS(ctx context.Context, purpose string) (*utls.UConn, error) {
	raw, err := c.dialer.DialContext(ctx, "tcp", c.server)
	if err != nil {
		return nil, err
	}
	conn := utls.UClient(raw, c.tunnelTLSConfig(), utls.HelloCustom)
	random := make([]byte, 32)
	if _, err = rand.Read(random); err != nil {
		raw.Close()
		return nil, err
	}
	if err = conn.SetClientRandom(random); err != nil {
		raw.Close()
		return nil, err
	}
	if err = conn.SetTLSVers(utls.VersionTLS11, utls.VersionTLS11, nil); err != nil {
		raw.Close()
		return nil, err
	}
	conn.HandshakeState.Hello.Vers = utls.VersionTLS11
	conn.HandshakeState.Hello.CipherSuites = []uint16{utls.TLS_RSA_WITH_RC4_128_SHA, utls.FAKE_TLS_EMPTY_RENEGOTIATION_INFO_SCSV}
	conn.HandshakeState.Hello.CompressionMethods = []uint8{0}
	conn.HandshakeState.Hello.SessionId = make([]byte, 32)
	copy(conn.HandshakeState.Hello.SessionId, purpose)
	conn.Extensions = []utls.TLSExtension{&utls.GenericExtension{Id: 15, Data: []byte{1}}}
	if err = conn.HandshakeContext(ctx); err != nil {
		conn.Close()
		return nil, fmt.Errorf("%s TLS handshake: %w", purpose, err)
	}
	return conn, nil
}

func arm(ctx context.Context, conn net.Conn) func() {
	if deadline, ok := ctx.Deadline(); ok {
		conn.SetDeadline(deadline)
	}
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { conn.Close(); close(done) })
	return func() {
		if !stop() {
			<-done
		}
		conn.SetDeadline(time.Time{})
	}
}

const l3SessionSize = 16

func (c *Client) token(ctx context.Context) ([48]byte, error) {
	var token [48]byte
	if len(c.session) != l3SessionSize {
		return token, errors.New("L3 token requires a 16-byte authenticated session")
	}
	raw, err := c.dialer.DialContext(ctx, "tcp", c.server)
	if err != nil {
		return token, err
	}
	conn := utls.UClient(raw, c.tokenTLSConfig(), utls.HelloGolang)
	defer conn.Close()
	defer arm(ctx, conn)()
	if err = conn.HandshakeContext(ctx); err != nil {
		return token, err
	}
	sid := hex.EncodeToString(conn.HandshakeState.ServerHello.SessionId)
	if len(sid) < 31 {
		return token, errors.New("VPN server TLS session identifier too short for L3 token")
	}
	// Send both requests on the same TLS session, as expected by ECAgent.
	for _, path := range []string{"/por/conf.csp", "/por/rclist.csp"} {
		if _, err = fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\nCookie: TWFID=%s\r\n\r\n", path, c.server, c.session); err != nil {
			return token, err
		}
	}
	reader := bufio.NewReader(conn)
	for i := 0; i < 2; i++ {
		resp, err := http.ReadResponse(reader, nil)
		if err != nil {
			return token, fmt.Errorf("token HTTP response: %w", err)
		}
		body, e := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		n := len(body)
		resp.Body.Close()
		if e != nil {
			return token, e
		}
		if n >= 4<<20 {
			return token, errors.New("token response too large")
		}
		if resp.StatusCode != 200 {
			return token, fmt.Errorf("token: %w", &HTTPStatusError{Status: resp.StatusCode})
		}
		// Some gateways report an expired session in a 200 Auth envelope.
		if expiredSessionReply(body) {
			return token, errRejectedSession
		}
		if i == 1 {
			c.resources = body
		}
	}
	copy(token[:31], sid[:31])
	copy(token[32:], c.session)
	return token, nil
}

var ErrStreamUnhandled = protocol.ErrStreamUnhandled

type StreamDialFunc = protocol.StreamDialFunc

type Tunnel struct {
	ResourceInfo    []resourceinfo.Entry // Optional read-only display data from the active protocol.
	Policy          *ResourcePolicy
	IP              netip.Addr
	control, tx, rx net.Conn
	once            sync.Once
	mu              sync.Mutex
	txMu, rxMu      sync.Mutex
	closed          bool
	ctx             context.Context
	cancel          context.CancelFunc
	reopen          func(context.Context, byte) (net.Conn, error)
	dialControl     func(context.Context) (net.Conn, error)
	controlToken    [48]byte
	heartbeatIP     netip.Addr
	lastTx          time.Time // under txMu, application packets only
	workers         sync.WaitGroup
	sessionErrors   chan error
	terminated      atomic.Bool
}

func (t *Tunnel) currentToken() [48]byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.controlToken
}

func (t *Tunnel) Close() error {
	t.once.Do(func() {
		t.mu.Lock()
		t.closed = true
		if t.cancel != nil {
			t.cancel()
		}
		conns := []net.Conn{t.control, t.tx, t.rx}
		t.mu.Unlock()
		for _, c := range conns {
			if c != nil {
				c.Close()
			}
		}
		t.workers.Wait()
	})
	return nil
}
func (t *Tunnel) WritePacket(p []byte) error {
	if t.Policy != nil && !t.Policy.Allow(p) {
		return nil
	}
	if len(p) < 20 || p[0]>>4 != 4 || int(binary.BigEndian.Uint16(p[2:4])) != len(p) {
		return errors.New("invalid outbound IPv4 packet")
	}
	t.txMu.Lock()
	defer t.txMu.Unlock()
	sent, err := t.writeIPv4Locked(p)
	if sent {
		t.lastTx = time.Now()
	}
	return err
}

func (t *Tunnel) writeIPv4Locked(p []byte) (bool, error) {
	conn, err := t.channel(5)
	if err != nil {
		return false, err
	}
	conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
	for len(p) > 0 {
		n, err := conn.Write(p)
		if err != nil {
			return false, t.recoverChannel(5, err)
		}
		if n == 0 {
			return false, t.recoverChannel(5, io.ErrShortWrite)
		}
		p = p[n:]
	}
	return true, nil
}

// TLS is a stream: reconstruct packets using IPv4 total length rather than
// assuming each Read corresponds to one IP packet.
func (t *Tunnel) ReadPacket() ([]byte, error) {
	return t.readPacket(nil)
}

func (t *Tunnel) ReadPacketInto(b []byte) ([]byte, error) {
	if len(b) < protocol.MaxPacketSize {
		return nil, io.ErrShortBuffer
	}
	return t.readPacket(b)
}

func (t *Tunnel) readPacket(b []byte) ([]byte, error) {
	t.rxMu.Lock()
	defer t.rxMu.Unlock()
	for attempt := 0; attempt < 3; {
		conn, err := t.channel(6)
		if err != nil {
			return nil, err
		}
		p, err := readIPv4Into(conn, b)
		if err == nil {
			if t.isDataHeartbeatReply(p) {
				diag.Printf(t.ctx, "easyconnect.data heartbeat_ack")
				continue
			}
			if t.Policy != nil {
				if e := t.Policy.ObserveDNS(p); e != nil {
					var routeErr *dnsRouteError
					if errors.As(e, &routeErr) {
						// Withhold the entire reply, including any unroutable
						// address, without spending a channel recovery attempt.
						continue
					}
					return nil, e
				}
			}
			return p, nil
		}
		if !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			var ne net.Error
			if !errors.As(err, &ne) {
				return nil, err
			}
		}
		if err = t.recoverChannel(6, err); err != nil {
			return nil, err
		}
		attempt++
	}
	return nil, errors.New("VPN receive channel repeatedly closed")
}
func readIPv4(r io.Reader) ([]byte, error) {
	return readIPv4Into(r, nil)
}
func readIPv4Into(r io.Reader, b []byte) ([]byte, error) {
	if len(b) < 20 {
		b = make([]byte, 20)
	}
	h := b[:20]
	if _, err := io.ReadFull(r, h); err != nil {
		return nil, err
	}
	size := int(binary.BigEndian.Uint16(h[2:4]))
	ihl := int(h[0]&15) * 4
	if h[0]>>4 != 4 || ihl < 20 || size < ihl {
		return nil, errors.New("invalid inbound IPv4 header")
	}
	if len(b) < size {
		b = make([]byte, size)
		copy(b, h)
	}
	p := b[:size]
	_, err := io.ReadFull(r, p[20:])
	return p, err
}

var errRejectedSession = errors.New("EasyConnect VPN 服务器会话已超时")

func expiredSessionReply(body []byte) bool {
	if !bytes.Contains(body, []byte("20014")) {
		return false
	}
	var reply struct {
		XMLName xml.Name `xml:"Auth"`
		Codes   []string `xml:"ErrorCode"`
	}
	return xml.Unmarshal(body, &reply) == nil && len(reply.Codes) == 1 && reply.Codes[0] == "20014"
}

func (c *Client) HasEnrollmentSession() bool {
	return !c.enrolledAt.IsZero()
}

// OpenEnrolledTunnel uses the first successful tunnel directly. Only an explicit
// rejection of the enrollment session permits one new password transaction.
func (c *Client) OpenEnrolledTunnel(ctx context.Context, username, password string) (*Tunnel, error) {
	if !c.HasEnrollmentSession() {
		return nil, errors.New("no pending EasyConnect enrollment")
	}
	defer func() { c.enrolledAt = time.Time{} }()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(time.Until(c.enrolledAt.Add(2 * time.Second))):
	}
	tunnel, err := c.openTunnel(ctx)
	if err == nil || ctx.Err() != nil {
		return tunnel, err
	}
	var status *HTTPStatusError
	if !errors.Is(err, errRejectedSession) && !(errors.As(err, &status) && status.Status == http.StatusUnauthorized) {
		return nil, err
	}
	c.http.CloseIdleConnections()
	c.resources = nil
	if err := c.login(ctx, username, password, true); err != nil {
		return nil, fmt.Errorf("EasyConnect 设备登记后重新登录失败：%w", err)
	}
	return c.openTunnel(ctx)
}

func (c *Client) openTunnel(ctx context.Context) (t *Tunnel, err error) {
	c.resourceView = nil
	sessionCtx := context.WithoutCancel(ctx)
	ctx, cancel := context.WithTimeout(ctx, c.timeout*4)
	defer cancel()
	tok, err := c.token(ctx)
	if err != nil {
		return nil, fmt.Errorf("obtain L3 token: %w", err)
	}
	policy, err := tunnelPolicy(ctx, c.resources)
	if err != nil {
		return nil, err
	}
	c.resourceView = policy.view
	// Some gateways reject immediate IP allocation after token/resource fetch.
	select {
	case <-time.After(time.Second):
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	t = &Tunnel{ResourceInfo: policy.entries, Policy: policy, controlToken: tok, dialControl: func(ctx context.Context) (net.Conn, error) {
		return c.tunnelTLS(ctx)
	}}
	t.ctx, t.cancel = context.WithCancel(sessionCtx)
	defer func(opened *Tunnel) {
		if err != nil {
			opened.Close()
		}
	}(t)
	control, openErr := c.tunnelTLS(ctx)
	if openErr != nil {
		return nil, openErr
	}
	t.control = control
	clear := arm(ctx, t.control)
	message := make([]byte, 64)
	copy(message[4:52], tok[:])
	for i := 60; i < 64; i++ {
		message[i] = 255
	}
	if _, err = t.control.Write(message); err != nil {
		clear()
		return nil, policy.counts.allocationError(err)
	}
	reply, err := readAllocation(ctx, t.control)
	clear()
	if err != nil {
		return nil, policy.counts.allocationError(err)
	}
	if reply[0] != 0 {
		return nil, policy.counts.allocationError(fmt.Errorf("VPN 服务器拒绝分配，代码 %d", reply[0]))
	}
	t.IP = netip.AddrFrom4([4]byte{reply[4], reply[5], reply[6], reply[7]})
	t.heartbeatIP = netip.AddrFrom4([4]byte(reply[12:16]))
	if _, limited := policy.limits[t.IP]; limited {
		return nil, fmt.Errorf("VPN 分配的 IP 地址 %s 与需要访问的地址相同。请联系管理员检查 VPN 设置。", t.IP)
	}
	if t.IP.IsUnspecified() || t.IP.IsMulticast() {
		return nil, policy.counts.allocationError(errors.New("VPN 服务器返回的虚拟 IP 无效"))
	}
	for _, step := range []struct {
		command, want byte
		dst           *net.Conn
	}{{5, 2, &t.tx}, {6, 1, &t.rx}} {
		conn, e := c.tunnelTLS(ctx)
		if e != nil {
			return nil, e
		}
		*step.dst = conn
		clear := arm(ctx, conn)
		message[0] = step.command
		for i := 0; i < 4; i++ {
			message[60+i] = reply[7-i]
		}
		if _, e = conn.Write(message); e == nil {
			// The gateway sends a 36-byte channel acknowledgement. Read exactly
			// this frame so coalesced IP packets stay available to ReadPacket.
			e = readChannelAck(conn, step.want)
		}
		clear()
		if e != nil {
			return nil, e
		}
	}
	t.reopen = func(ctx context.Context, command byte) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, c.timeout)
		defer cancel()
		conn, e := c.tunnelTLS(ctx)
		if e != nil {
			return nil, e
		}
		clear := arm(ctx, conn)
		defer clear()
		msg := make([]byte, 64)
		msg[0] = command
		token := t.currentToken()
		copy(msg[4:52], token[:])
		for i := 0; i < 4; i++ {
			msg[60+i] = reply[7-i]
		}
		if _, e = conn.Write(msg); e == nil {
			want := byte(1)
			if command == 5 {
				want = 2
			}
			e = readChannelAck(conn, want)
		}
		if e != nil {
			conn.Close()
			return nil, e
		}
		return conn, nil
	}
	return t, nil
}

func readChannelAck(r io.Reader, want byte) error {
	header := make([]byte, 36)
	if _, err := io.ReadFull(r, header[:1]); err != nil {
		return err
	}
	if header[0] != want {
		return &ChannelRejectedError{Code: header[0]}
	}
	_, err := io.ReadFull(r, header[1:])
	return err
}

func (t *Tunnel) channel(command byte) (net.Conn, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil, net.ErrClosed
	}
	if command == 5 {
		return t.tx, nil
	}
	return t.rx, nil
}
func (t *Tunnel) recoverChannel(command byte, cause error) error {
	if t.reopen == nil {
		return cause
	}
	old, err := t.channel(command)
	if err != nil {
		return err
	}
	old.Close()
	var replacement net.Conn
	for attempt := 0; attempt < 3; attempt++ {
		select {
		case <-t.ctx.Done():
			return net.ErrClosed
		case <-time.After(time.Duration(attempt+1) * 250 * time.Millisecond):
		}
		replacement, err = t.reopen(t.ctx, command)
		if err == nil {
			break
		}
		var rejected *ChannelRejectedError
		if errors.As(err, &rejected) {
			return fmt.Errorf("VPN session cannot resume channel: %w; full re-authentication required", err)
		}
	}
	if err != nil {
		return fmt.Errorf("VPN channel recovery failed: %w", err)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		replacement.Close()
		return net.ErrClosed
	}
	if command == 5 {
		t.tx = replacement
	} else {
		t.rx = replacement
	}
	log.Printf("VPN channel %d reconnected after transport interruption", command)
	// Never replay a partially sent IP packet: TCP retransmits itself; UDP may
	// lose this one datagram. Replaying bytes could corrupt the new stream.
	return nil
}

type ChannelRejectedError struct{ Code byte }

func (e *ChannelRejectedError) Error() string {
	return fmt.Sprintf("L3 channel rejected (code %d)", e.Code)
}

func (t *Tunnel) AllowsPacket(p []byte) bool { return t.Policy != nil && t.Policy.Allow(p) }

// OpenTunnel adapts EasyConnect's framed TLS channels to packet I/O.
func (c *Client) OpenTunnel(ctx context.Context) (*protocol.Tunnel, error) {
	t, err := c.openTunnel(ctx)
	if err != nil {
		return nil, err
	}
	return c.Transport(t), nil
}
func (c *Client) Transport(t *Tunnel) *protocol.Tunnel {
	result := &protocol.Tunnel{ResourceInfo: t.ResourceInfo, PacketConn: t, IP: t.IP, StartKeepAlive: func() { c.StartKeepAlive(t) }}
	if t.Policy != nil {
		result.Policy = t.Policy
	}
	return result
}
func (t *Tunnel) Read(buf []byte) (int, error) {
	packet, err := t.ReadPacketInto(buf)
	return len(packet), err
}
func (t *Tunnel) Write(packet []byte) (int, error) {
	if err := t.WritePacket(packet); err != nil {
		return 0, err
	}
	return len(packet), nil
}
