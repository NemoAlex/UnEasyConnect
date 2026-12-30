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
	"golang.org/x/crypto/ssh/knownhosts"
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
	first, err := d.DialContext(setup, "tcp", p.hops[0].address())
	if err != nil {
		return nil, fmt.Errorf("SSH 第一跳连接失败: %w", err)
	}
	c.first = first
	stop := context.AfterFunc(setup, func() { first.Close() })
	defer stop()
	for i, h := range p.hops {
		var raw net.Conn = first
		if i > 0 {
			raw, err = c.last.DialContext(setup, "tcp", h.address())
		}
		if err == nil {
			c.last, err = h.handshake(setup, p.home, raw, p.Trusted[h.address()])
		}
		if err != nil {
			first.Close()
			if setup.Err() != nil {
				return nil, setup.Err()
			}
			return nil, fmt.Errorf("SSH 第 %d 跳 (%s): %w", i+1, h.address(), err)
		}
	}
	if !stop() || setup.Err() != nil {
		first.Close()
		return nil, setup.Err()
	}
	go func() { c.last.Wait(); first.Close(); close(c.done) }()
	go c.keepalive()
	return c, nil
}

func (h hop) file(home, s string) (string, error) {
	s = strings.NewReplacer("%d", home, "%h", h.host, "%p", h.port, "%r", h.username).Replace(s)
	if strings.ContainsAny(s, "%$") {
		return "", errors.New("SSH 文件路径包含不支持的变量")
	}
	return expand(home, s), nil
}

// UnknownKey is returned before sending credentials. Changed or revoked
// keys and strict host policies never produce a confirmable error.
type UnknownKey struct{ Address, Algorithm, Fingerprint string }

func (e *UnknownKey) Error() string {
	return fmt.Sprintf("未知 SSH 主机公钥 %s %s，请核对后加入 known_hosts，末跳也可填写主机指纹", e.Algorithm, e.Fingerprint)
}

func (h hop) verify(home, approved string) (ssh.HostKeyCallback, error) {
	if h.fingerprint != "" {
		return func(_ string, _ net.Addr, key ssh.PublicKey) error {
			if ssh.FingerprintSHA256(key) != h.fingerprint {
				return errors.New("SSH 主机指纹与指定值不符，已拒绝连接")
			}
			return nil
		}, nil
	}
	file, e := h.file(home, h.known)
	if e != nil {
		return nil, e
	}
	check, err := knownhosts.New(file)
	if err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("无法读取 SSH known_hosts: %w", err)
	}
	return func(addr string, remote net.Addr, key ssh.PublicKey) error {
		if check != nil {
			err := check(addr, remote, key)
			if err == nil {
				return nil
			}
			var unknown *knownhosts.KeyError
			if !errors.As(err, &unknown) || len(unknown.Want) > 0 {
				return errors.New("SSH 主机公钥已更改、被撤销或验证失败，请核对 known_hosts")
			}
		}
		if h.strict {
			return errors.New("StrictHostKeyChecking 要求预先将 SSH 主机公钥加入 known_hosts")
		}
		pin := ssh.FingerprintSHA256(key)
		if approved != "" {
			if approved == pin {
				return nil
			}
			return errors.New("SSH 主机公钥与本次连接确认的指纹不符")
		}
		return &UnknownKey{addr, key.Type(), pin}
	}, nil
}

func (h hop) handshake(ctx context.Context, home string, raw net.Conn, approved string) (*ssh.Client, error) {
	verify, err := h.verify(home, approved)
	if err != nil {
		return nil, err
	}
	cfg := &ssh.ClientConfig{User: h.username, HostKeyCallback: verify}
	var signers []ssh.Signer
	explicit := len(h.identities) > 0
	// An explicitly configured password alone should not first offer every
	// key in the user's agent (servers may limit authentication attempts).
	if !explicit && h.password != "" {
		h.noAgent = true
	} else if !explicit {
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
			defer conn.Close()
			stop := context.AfterFunc(ctx, func() { conn.Close() })
			defer stop()
			if deadline, ok := ctx.Deadline(); ok {
				conn.SetDeadline(deadline)
			}
			if keys, e := agent.NewClient(conn).Signers(); e == nil {
				signers = append(signers, keys...)
			}
		}
	}
	if len(signers) > 0 {
		cfg.Auth = append(cfg.Auth, ssh.PublicKeys(signers...))
	}
	if h.password != "" {
		cfg.Auth = append(cfg.Auth, ssh.Password(h.password))
	}
	if len(cfg.Auth) == 0 && keyErr != nil {
		return nil, keyErr
	}
	sc, channels, requests, err := ssh.NewClientConn(raw, h.address(), cfg)
	if err != nil {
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

func (c *Client) keepalive() {
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-c.done:
			return
		case <-tick.C:
			timer := time.AfterFunc(90*time.Second, func() { c.Close() })
			_, _, err := c.last.SendRequest("keepalive@openssh.com", true, nil)
			timer.Stop()
			if err != nil {
				c.Close()
				return
			}
		}
	}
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
