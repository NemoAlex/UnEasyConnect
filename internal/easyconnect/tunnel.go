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
	"time"

	utls "github.com/refraction-networking/utls"
)

// Legacy data-channel handshake follows zju-connect's documented L3IP wire
// format. HTTPS authentication retains its separate modern TLS configuration.
func (c *Client) tunnelTLS(ctx context.Context) (*utls.UConn, error) {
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
	copy(conn.HandshakeState.Hello.SessionId, "L3IP")
	conn.Extensions = []utls.TLSExtension{&utls.GenericExtension{Id: 15, Data: []byte{1}}}
	if err = conn.HandshakeContext(ctx); err != nil {
		conn.Close()
		return nil, fmt.Errorf("L3IP TLS handshake: %w", err)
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
		return token, errors.New("gateway TLS session identifier too short for L3 token")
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

// ErrStreamUnhandled means StreamDial does not carry this TCP target.
// Callers send it through the packet tunnel instead.
var ErrStreamUnhandled = errors.New("stream dialer declined")

type Tunnel struct {
	Policy          *ResourcePolicy
	PacketConn      io.ReadWriteCloser // Packet-oriented transport supplied by other VPN protocols.
	StreamDial      func(context.Context, string, string) (net.Conn, error)
	IP              netip.Addr
	control, tx, rx net.Conn
	once            sync.Once
	mu              sync.Mutex
	txMu, rxMu      sync.Mutex
	closed          bool
	ctx             context.Context
	cancel          context.CancelFunc
	reopen          func(context.Context, byte) (net.Conn, error)
}

func (t *Tunnel) Close() error {
	t.once.Do(func() {
		if t.PacketConn != nil {
			t.PacketConn.Close()
			return
		}
		t.mu.Lock()
		defer t.mu.Unlock()
		t.closed = true
		if t.cancel != nil {
			t.cancel()
		}
		for _, c := range []net.Conn{t.control, t.tx, t.rx} {
			if c != nil {
				c.Close()
			}
		}
	})
	return nil
}
func (t *Tunnel) WritePacket(p []byte) error {
	if t.Policy != nil && !t.Policy.Allow(p) {
		return nil
	}
	if t.PacketConn != nil {
		n, err := t.PacketConn.Write(p)
		if err == nil && n != len(p) {
			return io.ErrShortWrite
		}
		return err
	}
	if len(p) < 20 || p[0]>>4 != 4 || int(binary.BigEndian.Uint16(p[2:4])) != len(p) {
		return errors.New("invalid outbound IPv4 packet")
	}
	t.txMu.Lock()
	defer t.txMu.Unlock()
	conn, err := t.channel(5)
	if err != nil {
		return err
	}
	conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
	for len(p) > 0 {
		n, err := conn.Write(p)
		if err != nil {
			return t.recoverChannel(5, err)
		}
		if n == 0 {
			return t.recoverChannel(5, io.ErrShortWrite)
		}
		p = p[n:]
	}
	return nil
}

// TLS is a stream: reconstruct packets using IPv4 total length rather than
// assuming each Read corresponds to one IP packet.
func (t *Tunnel) ReadPacket() ([]byte, error) {
	if t.PacketConn != nil {
		b := make([]byte, 65535)
		n, err := t.PacketConn.Read(b)
		return b[:n], err
	}
	t.rxMu.Lock()
	defer t.rxMu.Unlock()
	for attempt := 0; attempt < 3; attempt++ {
		conn, err := t.channel(6)
		if err != nil {
			return nil, err
		}
		p, err := readIPv4(conn)
		if err == nil {
			if t.Policy != nil {
				if e := t.Policy.ObserveDNS(p); e != nil {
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
	}
	return nil, errors.New("VPN receive channel repeatedly closed")
}
func readIPv4(r io.Reader) ([]byte, error) {
	h := make([]byte, 20)
	if _, err := io.ReadFull(r, h); err != nil {
		return nil, err
	}
	size := int(binary.BigEndian.Uint16(h[2:4]))
	ihl := int(h[0]&15) * 4
	if h[0]>>4 != 4 || ihl < 20 || size < ihl {
		return nil, errors.New("invalid inbound IPv4 header")
	}
	p := make([]byte, size)
	copy(p, h)
	_, err := io.ReadFull(r, p[20:])
	return p, err
}

var errRejectedSession = errors.New("EasyConnect 网关会话已超时")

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
	tunnel, err := c.OpenTunnel(ctx)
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
	return c.OpenTunnel(ctx)
}

func (c *Client) OpenTunnel(ctx context.Context) (t *Tunnel, err error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout*4)
	defer cancel()
	tok, err := c.token(ctx)
	if err != nil {
		return nil, fmt.Errorf("obtain L3 token: %w", err)
	}
	policy, err := parsePolicy(c.resources)
	if err != nil {
		return nil, err
	}
	// Some gateways reject immediate IP allocation after token/resource fetch.
	select {
	case <-time.After(time.Second):
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	t = &Tunnel{Policy: policy}
	t.ctx, t.cancel = context.WithCancel(context.Background())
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
		return nil, err
	}
	reply := make([]byte, 8)
	_, err = io.ReadFull(t.control, reply)
	clear()
	if err != nil {
		return nil, fmt.Errorf("allocate VPN IP: %w", err)
	}
	if reply[0] != 0 {
		return nil, fmt.Errorf("IP allocation rejected (code %d)", reply[0])
	}
	t.IP = netip.AddrFrom4([4]byte{reply[4], reply[5], reply[6], reply[7]})
	if t.IP.IsUnspecified() || t.IP.IsMulticast() {
		return nil, errors.New("gateway returned invalid virtual IP")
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
		copy(msg[4:52], tok[:])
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
