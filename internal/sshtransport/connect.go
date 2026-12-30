package sshtransport

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

type Client struct {
	first   net.Conn
	last    *ssh.Client
	timeout time.Duration
	done    chan struct{}
}

func (c *Client) FirstHop() netip.Addr {
	return c.first.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
}
func (c *Client) Done() <-chan struct{} { return c.done }
func (c *Client) Close() error          { return c.first.Close() }

// The deadline covers the complete chain, including key exchange at later
// hops. Only the first socket is local. Closing it unwinds all nested clients.
func (p Plan) Connect(ctx context.Context, d *net.Dialer, timeout time.Duration) (*Client, error) {
	setup, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	c := &Client{timeout: timeout, done: make(chan struct{})}
	// Keep the session's routing controls and never mutate the caller's dialer.
	local := *d
	if p.hops[0].noTCPKeepAlive {
		local.KeepAlive = -1
		local.KeepAliveConfig = net.KeepAliveConfig{}
	}
	for i, h := range p.hops {
		dial := local.DialContext
		if i > 0 {
			dial = c.last.DialContext
		}
		if err := p.connectHop(setup, c, h, dial); err != nil {
			if c.first != nil {
				c.Close()
			}
			close(c.done)
			return nil, fmt.Errorf("SSH 第 %d 跳 (%s): %w", i+1, h.address(), err)
		}
	}
	go func() { c.last.Wait(); c.Close(); close(c.done) }()
	return c, nil
}

type dialFunc func(context.Context, string, string) (net.Conn, error)

// Retry establishing a TCP connection or direct-tcpip channel only. A failed
// host-key check, handshake or authentication is never replayed here.
func (p Plan) connectHop(ctx context.Context, c *Client, h hop, dial dialFunc) error {
	for attempt := 1; ; attempt++ {
		if attempt > 1 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Second):
			}
		}
		var setup context.Context
		var cancel context.CancelFunc
		if h.connectTimeout > 0 {
			setup, cancel = context.WithTimeout(ctx, h.connectTimeout)
		} else {
			setup, cancel = context.WithCancel(ctx)
		}
		raw, err := dial(setup, "tcp", h.address())
		if err != nil {
			cancel()
			var rejected *ssh.OpenChannelError
			if attempt >= h.attempts || ctx.Err() != nil ||
				errors.As(err, &rejected) && rejected.Reason != ssh.ConnectionFailed {
				return err
			}
			continue
		}
		if c.first == nil {
			c.first = raw
		}
		stop := context.AfterFunc(setup, func() { c.Close() })
		var activity *activityConn
		if h.aliveInterval > 0 {
			activity = &activityConn{Conn: raw, start: time.Now()}
			raw = activity
		}
		client, err := h.handshake(setup, p.home, raw, p.Trusted[h.address()])
		stop()
		if setup.Err() != nil {
			err = setup.Err()
		}
		cancel()
		if err != nil {
			return err
		}
		c.last = client
		if activity != nil {
			go c.keepalive(activity, client, h.aliveInterval, h.aliveCount)
		}
		return nil
	}
}

func (h hop) file(home, s string) (string, error) {
	s = strings.NewReplacer("%d", home, "%h", h.host, "%p", h.port, "%r", h.username).Replace(s)
	if strings.ContainsAny(s, "%$") {
		return "", errors.New("SSH 文件路径包含不支持的变量")
	}
	return expand(home, s), nil
}

func (h hop) handshake(ctx context.Context, home string, raw net.Conn, approved string) (*ssh.Client, error) {
	cfg, err := h.hostKeyConfig(home, approved, raw.RemoteAddr())
	if err != nil {
		return nil, err
	}
	var keyErr error
	for _, method := range h.authOrder {
		switch method {
		case "publickey":
			// Load keys and contact the agent only when this method is tried.
			cfg.Auth = append(cfg.Auth, ssh.PublicKeysCallback(func() ([]ssh.Signer, error) {
				keys, err := h.signers(ctx, home)
				keyErr = err
				return keys, err
			}))
		case "password":
			if h.password != "" {
				cfg.Auth = append(cfg.Auth, ssh.Password(h.password))
			}
		}
	}
	sc, channels, requests, err := ssh.NewClientConn(raw, h.address(), cfg)
	if err != nil {
		if len(cfg.HostKeyAlgorithms) > 0 && strings.Contains(err.Error(), "no common algorithm for host key") {
			return nil, errors.New("SSH 服务器未提供与 known_hosts 记录匹配的主机公钥类型，已拒绝连接，请核对服务器配置和主机公钥")
		}
		if strings.Contains(err.Error(), "unable to authenticate") {
			if keyErr != nil {
				return nil, keyErr
			}
			return nil, errors.New("SSH 认证失败，请检查用户名、密码、私钥或 SSH Agent")
		}
		return nil, err
	}
	return ssh.NewClient(sc, channels, requests), nil
}

func (h hop) signers(ctx context.Context, home string) ([]ssh.Signer, error) {
	var signers []ssh.Signer
	explicit := len(h.identities) > 0
	if !explicit {
		h.identities = []string{"~/.ssh/id_ed25519", "~/.ssh/id_ecdsa", "~/.ssh/id_rsa"}
	}
	var keyErr error
	for _, identity := range h.identities {
		if identity == "none" {
			continue
		}
		file, err := h.file(home, identity)
		if err != nil {
			return nil, err
		}
		data, err := os.ReadFile(file)
		if err != nil {
			if !explicit && os.IsNotExist(err) {
				continue
			}
			return nil, fmt.Errorf("无法读取 SSH 私钥: %w", err)
		}
		signer, err := ssh.ParsePrivateKey(data)
		var missing *ssh.PassphraseMissingError
		if errors.As(err, &missing) && h.passphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase(data, []byte(h.passphrase))
		}
		if err != nil {
			keyErr = errors.New("SSH 私钥格式错误、缺少口令或口令不正确，请检查私钥或 SSH Agent")
			continue
		}
		signers = append(signers, signer)
	}
	if !h.noAgent && !h.identitiesOnly {
		if conn, e := dialAgent(ctx); e == nil {
			// The handshake context is canceled as soon as authentication ends.
			context.AfterFunc(ctx, func() { conn.Close() })
			if deadline, ok := ctx.Deadline(); ok {
				conn.SetDeadline(deadline)
			}
			if keys, e := agent.NewClient(conn).Signers(); e == nil {
				signers = append(signers, keys...)
			}
		}
	}
	if len(signers) == 0 {
		return nil, keyErr
	}
	return signers, nil
}

func (c *Client) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, net.UnknownNetworkError(network)
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	ch, err := c.last.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	return withDeadlines(ch), nil
}

// ssh.channel has no deadlines. In-memory pipes provide interruptible reads
// and writes without changing the shared socket's deadline. A read timeout
// leaves late data available to the next read. FIN drains pending writes.
type stream struct {
	net.Conn
	read, write net.Conn
}

func withDeadlines(ch net.Conn) net.Conn {
	r, in := net.Pipe()
	w, out := net.Pipe()
	go func() { defer in.Close(); io.Copy(in, ch) }()
	go func() {
		defer out.Close()
		if _, err := io.Copy(ch, out); err == nil {
			if f, ok := ch.(interface{ CloseWrite() error }); ok {
				f.CloseWrite()
			}
		}
	}()
	return &stream{ch, r, w}
}
func (s *stream) Read(p []byte) (int, error)         { return s.read.Read(p) }
func (s *stream) Write(p []byte) (int, error)        { return s.write.Write(p) }
func (s *stream) CloseWrite() error                  { return s.write.Close() }
func (s *stream) Close() error                       { s.read.Close(); s.write.Close(); return s.Conn.Close() }
func (s *stream) SetReadDeadline(t time.Time) error  { return s.read.SetReadDeadline(t) }
func (s *stream) SetWriteDeadline(t time.Time) error { return s.write.SetWriteDeadline(t) }
func (s *stream) SetDeadline(t time.Time) error {
	return errors.Join(s.SetReadDeadline(t), s.SetWriteDeadline(t))
}
