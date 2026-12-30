package topsec

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"uneasyconnect/internal/protocol"
)

const naConnect = "CONNECT 127.0.0.1:4430 HTTP/1.1\r\nhost:127.0.0.1\r\nUser-Agent: VONE-NA\r\nProxy-Connection: Keep-Alive\r\n\r\n"

// The gateway selects the transport before authentication. Never retry a
// failed handshake with the other protocol. SM4 framing is negotiated separately.
func (c *Client) dialData(ctx context.Context) (net.Conn, error) {
	switch c.dataProtocol {
	case "0":
		cfg := gatewayTLSConfig(c.opts)
		cfg.ServerName = c.entry.Hostname()
		raw, err := c.opts.Dialer.DialContext(ctx, "tcp", c.dataEndpoint)
		if err != nil {
			return nil, err
		}
		conn := tls.Client(raw, cfg)
		if err := conn.HandshakeContext(ctx); err != nil {
			raw.Close()
			return nil, err
		}
		return conn, nil
	case "1":
		cfg, err := c.gatewayTLCPConfig(c.caPEM)
		if err != nil {
			return nil, err
		}
		return DialTLCP(ctx, c.opts.Dialer, c.dataEndpoint, c.opts.Timeout, cfg)
	default:
		return nil, errors.New("TopSAP 数据通道仅支持 TLS 或 TLCP")
	}
}

// OpenTunnel opens the verified NG/SM4 data channel without changing OS routes.
// The caller owns the returned packet transport and must close it.
func (c *Client) OpenTunnel(ctx context.Context) (*protocol.Tunnel, error) {
	if c.closed || c.session == "" || c.dataEndpoint == "" {
		return nil, errors.New("TopSAP authenticated session required")
	}
	if c.tunnel != nil {
		return nil, errors.New("TopSAP tunnel already opened")
	}
	var policy struct {
		User struct {
			Version  string `json:"vpn_version"`
			SM       string `json:"sm_priority"`
			Compress string `json:"compress"`
		} `json:"user_param"`
	}
	switch {
	case json.Unmarshal(c.loginInfo, &policy) != nil:
		return nil, errors.New("无法解析 TopSAP 登录响应中的隧道策略")
	case policy.User.Version != "ngvone":
		return nil, errors.New("TopSAP 数据隧道仅支持 NG（ngvone），VPN 服务器未返回兼容版本")
	case policy.User.SM != "SM4":
		return nil, errors.New("TopSAP 数据隧道仅支持 SM4，VPN 服务器未指定该加密方式")
	case policy.User.Compress != "off":
		return nil, errors.New("TopSAP 数据隧道要求关闭压缩，VPN 服务器未返回 compress=off")
	}
	config, err := parseNetworkConfig(c.loginInfo)
	if err != nil {
		return nil, err
	}
	setup, cancel := context.WithTimeout(ctx, c.opts.Timeout)
	defer cancel()
	conn, err := c.dialData(setup)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			conn.Close()
		}
	}()
	deadline, _ := setup.Deadline()
	conn.SetDeadline(deadline)
	stop := context.AfterFunc(setup, func() { conn.Close() })
	defer stop()
	f, err := tunnelLoginFrame(c.session, 0, "", true, true)
	if err != nil {
		return nil, err
	}
	b, _ := f.MarshalBinary()
	b = append([]byte(naConnect), b...)
	if err = writeAll(conn, b); err != nil {
		return nil, err
	}
	ack, err := ReadFrame(conn)
	if err != nil {
		return nil, err
	}
	if err = validateTunnelLoginAck(ack); err != nil {
		return nil, err
	}
	// The verified SM4 gateway assigns network parameters during authentication.
	if len(ack.Payload) != 0 {
		return nil, errors.New("TopSAP 握手确认包包含尚不支持的网络配置")
	}
	if !stop() || setup.Err() != nil {
		return nil, setup.Err()
	}
	if err = conn.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	p := &packetConn{conn: conn, timeout: c.opts.Timeout}
	// Native client announces network readiness with type 7 and eight zero bytes.
	if err = p.send(Frame{Type: 7, Version: 1, Payload: make([]byte, 8)}); err != nil {
		return nil, err
	}
	c.tunnel = p
	ok = true
	return &protocol.Tunnel{IP: config.Address, PacketConn: p}, nil
}

type packetConn struct {
	conn    net.Conn
	timeout time.Duration
	tx, rx  sync.Mutex
	once    sync.Once
}

func (p *packetConn) Close() error {
	var err error
	p.once.Do(func() { err = p.conn.Close() })
	return err
}
func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}
func (p *packetConn) send(f Frame) error {
	b, err := f.MarshalBinary()
	if err != nil {
		return err
	}
	p.tx.Lock()
	defer p.tx.Unlock()
	if err = p.conn.SetWriteDeadline(time.Now().Add(p.timeout)); err != nil {
		return err
	}
	err = writeAll(p.conn, b)
	if err != nil {
		p.Close()
	}
	return err
}
func validIPv4(b []byte) bool {
	return len(b) >= 20 && b[0]>>4 == 4 && int(b[0]&15)*4 >= 20 && int(b[0]&15)*4 <= len(b) && int(binary.BigEndian.Uint16(b[2:4])) == len(b)
}
func (p *packetConn) Write(b []byte) (int, error) {
	if !validIPv4(b) {
		return 0, errors.New("invalid TopSAP outbound IPv4 packet")
	}
	if err := p.send(Frame{Type: 15, Version: 1, Payload: b}); err != nil {
		return 0, err
	}
	return len(b), nil
}
func (p *packetConn) Read(b []byte) (int, error) {
	p.rx.Lock()
	defer p.rx.Unlock()
	for {
		f, err := ReadFrame(p.conn)
		if err != nil {
			return 0, err
		}
		if f.Return != 0 {
			return 0, fmt.Errorf("TopSAP 数据通道返回错误码 %d", f.Return)
		}
		if f.Compressed() || f.Version > 1 {
			return 0, errors.New("TopSAP 数据帧版本或压缩方式不受支持")
		}
		switch f.Type {
		case 15:
			if !validIPv4(f.Payload) {
				return 0, errors.New("invalid TopSAP inbound IPv4 packet")
			}
			if len(b) < len(f.Payload) {
				return 0, io.ErrShortBuffer
			}
			return copy(b, f.Payload), nil
		case 9: // Native keepalive has no payload.
			if len(f.Payload) != 0 {
				return 0, errors.New("invalid TopSAP keepalive")
			}
		case 8:
			return 0, validateTunnelLoginAck(f)
		default:
			return 0, errors.New("收到尚不支持的 TopSAP 隧道控制帧")
		}
	}
}

func (c *Client) KeepAlive(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if c.tunnel == nil {
		return errors.New("TopSAP tunnel not open")
	}
	return c.tunnel.send(Frame{Type: 9, Version: 1})
}

// Resources exposes authenticated split-route topology and DNS, never portal advertisements.
func (c *Client) Resources() (protocol.Resources, error) {
	return parseRouteResources(c.loginInfo)
}
