package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"time"

	"uneasyconnect/internal/diagnostic"
	"uneasyconnect/internal/sshtransport"
)

var errSSHExited = errors.New("SSH 隧道已断开")

func runSSH(ctx context.Context, cfg *Config, path string, out io.Writer, reconnecting bool, ready func()) error {
	if cfg.Protocol == "ssh" && cfg.Mode == "probe" {
		return errors.New("SSH 不支持 VPN 服务器检测，请使用 debug login 验证连接")
	}
	opts := cfg.SSH
	if cfg.Protocol == "ssh" {
		if err := cfg.loginValues(ctx); err != nil {
			return &stopReconnectError{err}
		}
		opts.Username, opts.Password = cfg.Username, cfg.Password
	}
	plan, err := sshtransport.Resolve(opts)
	if err != nil {
		return &stopReconnectError{err}
	}
	for _, key := range plan.IgnoredOptions {
		diagnostic.Printf(ctx, "ssh.config option=%s result=ignored", key)
	}
	timeout, _ := time.ParseDuration(cfg.Timeout)
	var client *sshtransport.Client
	for {
		plan.Trusted = cfg.sshTrusted
		client, err = plan.Connect(ctx, cfg.session.dialer(timeout), timeout)
		if err == nil {
			break
		}
		var unknown *sshtransport.UnknownKey
		if reconnecting || cfg.editorProbe || !errors.As(err, &unknown) || !cfg.confirmSSHKey(ctx, unknown) {
			return err
		}
		if cfg.sshTrusted == nil {
			cfg.sshTrusted = make(map[string]string)
		}
		cfg.sshTrusted[unknown.Address] = unknown.Fingerprint
	}
	defer client.Close()
	session, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	go func() {
		select {
		case <-client.Done():
			cancel(errSSHExited)
		case <-session.Done():
		}
	}()
	if cfg.Protocol == "ssh" {
		cfg.Username = plan.Username()
		err = runSSHAccess(session, cfg, client, out, ready)
	} else {
		route := outboundPath{ssh: client}
		if ip := client.FirstHop(); ip.Is4() {
			route.firstHop = []netip.Addr{ip}
		}
		err = route.run(session, cfg, path, out, reconnecting, ready)
	}
	var cleanup *cleanupError
	var stop *stopReconnectError
	if errors.Is(context.Cause(session), errSSHExited) && !errors.As(err, &cleanup) && !errors.As(err, &stop) {
		return fmt.Errorf("%w: %w", errSSHExited, io.ErrUnexpectedEOF)
	}
	return err
}

// Trust is scoped to this Connect call. A profile never writes to the
// user's OpenSSH trust store or silently accepts a different host key.
func (cfg *Config) confirmSSHKey(ctx context.Context, k *sshtransport.UnknownKey) bool {
	message := fmt.Sprintf("%s\n%s\n\n仅本次连接及其自动重连有效。长期使用请配置 known_hosts 或末跳指纹。", k.Algorithm, k.Fingerprint)
	if cfg.session != nil && cfg.session.manager.CertificateUI != nil {
		req := CertificateRequest{SSH: true, Server: k.Address, Entries: []CertificateEntry{{Message: message}}}
		selected := cfg.session.manager.CertificateUI.ConfirmCertificates(ctx, cfg.profilePath, req)
		return len(selected) == 1 && selected[0] == 0 && ctx.Err() == nil
	}
	if !isInteractiveTerminal() {
		return false
	}
	ok, err := terminalConfirm(ctx, int(os.Stdin.Fd()), "请通过可信渠道核对 SSH 主机 "+k.Address+" 的指纹\n"+message, "本次信任并重试？")
	return err == nil && ok
}
