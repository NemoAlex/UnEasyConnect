package client

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

func validSSHHost(host string) bool {
	return host != "" && !strings.HasPrefix(host, "-") && !strings.ContainsAny(host, " \t\r\n\x00/\\;&|$\x60<>\"'()")
}

func sshCommand(s SSHOptions, ctx context.Context, args ...string) (*exec.Cmd, error) {
	exe := s.Executable
	if exe == "" {
		exe = "ssh"
	}
	bin, err := exec.LookPath(exe)
	if err != nil {
		msg := "未找到 OpenSSH 客户端，请安装 OpenSSH 或检查 SSH 可执行文件路径"
		if runtime.GOOS == "windows" {
			msg = "未找到 OpenSSH 客户端，请在 Windows 设置 → 可选功能中安装「OpenSSH 客户端」，或检查 SSH 可执行文件路径"
		}
		return nil, errors.New(msg)
	}
	cmd := exec.CommandContext(ctx, bin)
	home, err := prepareUserCommand(cmd)
	if err != nil {
		return nil, err
	}
	cmd.WaitDelay = time.Second
	if f := s.ConfigFile; f != "" {
		if strings.HasPrefix(f, "~/") {
			f = filepath.Join(home, f[2:])
		}
		cmd.Args = append(cmd.Args, "-F", f)
	}
	cmd.Args = append(cmd.Args, args...)
	return cmd, nil
}

// Follow the first jump recursively. OpenSSH handles all actual authentication
// and forwarding. Arbitrary ProxyCommand programs have no inferable peer.
func sshFirstHop(s SSHOptions, ctx context.Context) (string, error) {
	host := s.Host
	seen := map[string]bool{}
	for len(seen) < 32 && !seen[host] && validSSHHost(host) {
		seen[host] = true
		cmd, err := sshCommand(s, ctx, "-G", "-N", "-T", host)
		if err != nil {
			return "", err
		}
		out, err := cmd.Output()
		if err != nil {
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			return "", fmt.Errorf("无法读取 OpenSSH 配置，请检查 ssh -G 的输出: %w", err)
		}
		fields := map[string]string{}
		for _, line := range strings.Split(string(out), "\n") {
			k, v, _ := strings.Cut(line, " ")
			fields[k] = strings.TrimSpace(v)
		}
		jump := fields["proxyjump"]
		if jump == "" || jump == "none" {
			if proxy := fields["proxycommand"]; proxy != "" && proxy != "none" {
				return "", nil
			}
			if fields["hostname"] == "" {
				return "", errors.New("OpenSSH 未返回目标主机名")
			}
			return fields["hostname"], nil
		}
		host, _, _ = strings.Cut(jump, ",")
		host = strings.TrimPrefix(host, "ssh://")
		if i := strings.LastIndexByte(host, '@'); i >= 0 {
			host = host[i+1:]
		}
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		host = strings.Trim(host, "[]")
	}
	return "", errors.New("SSH ProxyJump 路径无效、循环或过长")
}

func probeSOCKS5(ctx context.Context, addr string) bool {
	conn, err := (&net.Dialer{Timeout: 150 * time.Millisecond}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return false
	}
	defer conn.Close()
	deadline := time.Now().Add(200 * time.Millisecond)
	if end, ok := ctx.Deadline(); ok && end.Before(deadline) {
		deadline = end
	}
	conn.SetDeadline(deadline)
	if _, err = conn.Write([]byte{5, 1, 0}); err != nil {
		return false
	}
	var reply [2]byte
	_, err = io.ReadFull(conn, reply[:])
	return err == nil && reply == [2]byte{5, 0}
}

// Only read stderr after Wait. Do not forward arbitrary ProxyCommand output.
type sshLog struct {
	buf      bytes.Buffer
	accepted chan struct{}
	marker   []byte
}

func newSSHLog(addr string) *sshLog {
	_, port, _ := net.SplitHostPort(addr)
	return &sshLog{
		accepted: make(chan struct{}),
		marker:   []byte("debug1: Connection to port " + port + " forwarding to socks port 0 requested."),
	}
}

func (b *sshLog) Write(p []byte) (int, error) {
	const limit = 8192
	if len(p) > limit {
		b.buf.Reset()
		b.buf.Write(p[len(p)-limit:])
	} else {
		if b.buf.Len()+len(p) > limit {
			b.buf.Next(b.buf.Len() + len(p) - limit)
		}
		b.buf.Write(p)
	}
	// A SOCKS greeting alone could have come from another local process.
	// OpenSSH emits this DEBUG1 event when accepting a dynamic connection.
	if b.marker != nil && bytes.Contains(b.buf.Bytes(), b.marker) {
		close(b.accepted)
		b.marker = nil
	}
	return len(p), nil
}

func sshFailure(log string) error {
	switch {
	case strings.Contains(log, "Host key verification failed"), strings.Contains(log, "REMOTE HOST IDENTIFICATION HAS CHANGED"):
		return errors.New("SSH 主机公钥校验失败，请在终端核实主机并检查 known_hosts")
	case strings.Contains(log, "Permission denied"):
		return errors.New("SSH 认证失败，请检查用户名、密钥和 SSH Agent，确保可以免交互登录")
	case strings.Contains(log, "Bad configuration"), strings.Contains(log, "Can't open user config"), strings.Contains(log, "Bad owner"):
		return errors.New("OpenSSH 配置错误，请检查配置文件及权限")
	}
	return fmt.Errorf("SSH 隧道断开，请检查 OpenSSH 配置和跳板机连接: %w", io.ErrUnexpectedEOF)
}

func runSSH(ctx context.Context, base *Config, path string, out io.Writer, reconnecting bool, ready func()) error {
	// The listener and route exclusions belong to this attempt. Preserve any
	// interactive VPN credential change for the next automatic login.
	cfg := *base
	// Custom SSH ProxyCommands may only expose the first hop via manual exclusions.
	if cfg.Exclude != "" {
		for _, addr := range strings.Split(cfg.Exclude, ",") {
			prefix, err := parseExclusion(addr)
			if err != nil {
				return err
			}
			if prefix.Bits() != 32 {
				continue
			}
			if err := cfg.session.protectEndpoint(ctx, prefix.Addr()); err != nil {
				return err
			}
		}
	}

	defer func() {
		base.Username = cfg.Username
		base.externalUsername = cfg.externalUsername
		base.Password = cfg.Password
		base.externalPassword = cfg.externalPassword
		base.ATrustDomain = cfg.ATrustDomain
		base.domainPinned = cfg.domainPinned
		base.ATrustDeviceID = cfg.ATrustDeviceID
		base.TopsecDeviceID = cfg.TopsecDeviceID
		base.revision = cfg.revision
		base.certificateConfirmed = cfg.certificateConfirmed
		base.fingerprints, base.tunnelPins = cfg.fingerprints, cfg.tunnelPins
		base.Listen = cfg.Listen
	}()
	timeout, _ := time.ParseDuration(cfg.Timeout)
	setup, stop := context.WithTimeout(ctx, timeout)
	defer stop()
	if cfg.Mode == "connect" || cfg.Mode == "plan" || cfg.session != nil {
		hop, err := sshFirstHop(cfg.SSH, setup)
		if err != nil {
			return err
		}
		if hop == "" {
			fmt.Fprintln(out, "SSH ProxyCommand 无法自动识别第一跳，请通过 network.tun_routes.exclude 排除实际出口 IP")
		} else {
			ips, err := net.DefaultResolver.LookupNetIP(setup, "ip", hop)
			if err != nil {
				return fmt.Errorf("resolve SSH first hop: %w", err)
			}
			for _, ip := range ips {
				if ip.Unmap().Is4() {
					if err := cfg.session.protectEndpoint(ctx, ip); err != nil {
						return err
					}
					cfg.sshFirstHop = append(cfg.sshFirstHop, ip.Unmap())
				}
			}
		}
	}
	return retrySSHPort(setup, func(addr string) error {
		return sshForward(ctx, setup, cfg.SSH, addr, func(session context.Context) error {
			stop()
			cfg.Proxy = "socks5h://" + addr
			return runConfigured(session, &cfg, path, out, reconnecting, ready)
		})
	})
}

var errSSHPortBusy = errors.New("SSH 动态转发端口已被占用")

func retrySSHPort(setup context.Context, attempt func(string) error) error {
	const maxAttempts = 3
	for i := 0; i < maxAttempts; i++ {
		if err := setup.Err(); err != nil {
			return err
		}
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return err
		}
		addr := ln.Addr().String()
		if err = ln.Close(); err != nil {
			return err
		}
		if err = attempt(addr); !errors.Is(err, errSSHPortBusy) {
			return err
		}
	}
	return fmt.Errorf("%w，已尝试 %d 次", errSSHPortBusy, maxAttempts)
}

func sshPortConflict(log, addr string) bool {
	_, port, _ := net.SplitHostPort(addr)
	for _, line := range strings.Split(log, "\n") {
		line = strings.ToLower(line)
		if !strings.Contains(line, "bind [127.0.0.1]:"+port+":") && !strings.Contains(line, "bind 127.0.0.1:"+port+":") {
			continue
		}
		if strings.Contains(line, "address already in use") || strings.Contains(line, "only one usage of each socket address") || strings.Contains(line, "10048") {
			return true
		}
	}
	return false
}

var errSSHExited = errors.New("SSH forward exited")

func sshForward(ctx, setup context.Context, opts SSHOptions, addr string, connected func(context.Context) error) error {
	session, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	// Keep the forward available until the session has completed bounded
	// cleanup (including a user-requested logout).
	process, stopProcess := context.WithCancel(context.WithoutCancel(ctx))
	defer stopProcess()
	// Own a foreground process, even when the user's config enables multiplexing.
	cmd, err := sshCommand(opts, process, "-N", "-T", "-o", "LogLevel=DEBUG1",
		"-o", "BatchMode=yes", "-o", "ControlPath=none",
		"-o", "GatewayPorts=no", "-o", "ExitOnForwardFailure=yes",
		"-o", "ServerAliveInterval=30", "-o", "ServerAliveCountMax=3",
		"-o", "IgnoreUnknown=ForkAfterAuthentication", "-o", "ForkAfterAuthentication=no",
		"-D", addr, opts.Host)
	if err != nil {
		return err
	}
	log := newSSHLog(addr)
	cmd.Stderr = log
	if err = cmd.Start(); err != nil {
		return fmt.Errorf("无法启动 OpenSSH，请检查客户端安装和执行权限: %w", err)
	}
	done := make(chan struct{})
	go func() { cmd.Wait(); close(done); cancel(errSSHExited) }()
	defer func() { stopProcess(); <-done }()
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	accepted := log.accepted
	// Keep probing until OpenSSH has accepted a connection and a greeting
	// succeeds. A process squatting on the port may disappear before SSH binds.
	greeted := false
	for accepted != nil || !greeted {
		select {
		case <-setup.Done():
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("SSH 动态转发未通过就绪检查: %w", setup.Err())
		case <-done:
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if sshPortConflict(log.buf.String(), addr) {
				return errSSHPortBusy
			}
			return sshFailure(log.buf.String())
		case <-accepted:
			accepted = nil
		case <-tick.C:
			greeted = probeSOCKS5(setup, addr)
		}
	}
	tick.Stop()
	if err := setup.Err(); err != nil {
		return err
	}
	select {
	case <-done:
		return sshFailure(log.buf.String())
	default:
	}
	err = connected(session)
	select {
	case <-done:
		var cleanup *cleanupError
		var stop *stopReconnectError
		if ctx.Err() == nil && !errors.As(err, &cleanup) && !errors.As(err, &stop) {
			return sshFailure(log.buf.String())
		}
	default:
	}
	return err
}
