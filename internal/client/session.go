package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"uneasyconnect/internal/atrust"
	diag "uneasyconnect/internal/diagnostic"
	"uneasyconnect/internal/easyconnect"
	"uneasyconnect/internal/protocol"
	"uneasyconnect/internal/topsec"
)

type vpnClient = protocol.Client

func loginClient(ctx context.Context, cfg *Config, c vpnClient, reconnecting bool) error {
	loginStart := time.Now()
	method := "password"
	if cfg.TopsecMethod != "" {
		method = cfg.TopsecMethod
	}
	if cfg.CertLogin {
		method = "cert"
	}
	if cfg.Protocol == "atrust" {
		method = atrust.AuthType(cfg.ATrustMethod)
	}
	diag.Printf(ctx, "login.begin method=%s reconnecting=%t", method, reconnecting)
	var loginErr error
	if ec, ok := c.(*easyconnect.Client); ok {
		if reconnecting || cfg.CertLogin {
			loginErr = ec.Login(ctx, cfg.Username, cfg.Password)
		} else {
			loginErr = loginInteractivePassword(ctx, ec, cfg)
		}
	} else {
		loginErr = c.Login(ctx, cfg.Username, cfg.Password)
	}
	diag.Printf(ctx, "login.end elapsed_ms=%d result=%s", time.Since(loginStart).Milliseconds(), diag.Result(loginErr))
	cfg.closeCaptchaWeb(loginErr == nil)
	if err := loginErr; err != nil {
		if errors.Is(err, atrust.ErrPasswordChange) || errors.Is(err, easyconnect.ErrLoginUnconfirmed) || errors.Is(err, topsec.ErrLoginUnconfirmed) {
			return &stopReconnectError{err}
		}
		// A lost response to an authentication POST may hide a successful submission.
		var requestErr *url.Error
		if reconnecting && cfg.Protocol == "atrust" && errors.As(err, &requestErr) && strings.EqualFold(requestErr.Op, http.MethodPost) {
			return &stopReconnectError{fmt.Errorf("aTrust 登录结果未确认，请手动连接: %w", err)}
		}
		return err
	}

	return nil
}

func (route outboundPath) runClientSession(ctx context.Context, cfg *Config, c vpnClient, out io.Writer, reconnecting bool, ready func()) (resultErr error) {
	if err := loginClient(ctx, cfg, c, reconnecting); err != nil {
		return err
	}
	if ec, ok := c.(*easyconnect.Client); ok && (cfg.Mode == "connect" || cfg.Mode == "socks" || cfg.Mode == "unified_socks") {
		// Registered before the tunnel cleanup so all session-switch workers
		// have stopped by the time we use the latest session cookie.
		defer func() {
			if ctx.Err() != context.Canceled || errors.Is(context.Cause(ctx), errSSHExited) || errors.Is(resultErr, easyconnect.ErrSessionTerminated) {
				return
			}
			if err := ec.Logout(ctx); err != nil {
				fmt.Fprintln(out, "EasyConnect 已断开，VPN 服务器未确认注销。")
			}
		}()
	}
	if ac, ok := c.(*atrust.Client); ok {
		// Reconnects reuse the selected domain even if saving was declined.
		cfg.ATrustDomain = ac.LoginDomain()
		if cfg.unified != nil && ac.LoginUsername() != cfg.Username {
			return &stopReconnectError{errors.New("SOCKS5共享端口账号与 VPN 服务器返回的账号不一致")}
		}
		if ac.ReusedLogin() && (cfg.unified != nil || cfg.session != nil && cfg.session.change != nil) {
			return &stopReconnectError{errors.New("VPN 服务器复用了已有会话，无法确认认证域，请退出原会话后重试")}
		}
		cfg.domainPinned = !ac.ReusedLogin()
		ready = cfg.domainReady(ctx, ac, out, reconnecting, ready)
	}

	switch cfg.Mode {
	case "resources":
		return queryResources(ctx, cfg, c, out)
	case "apps", "web":
		return runWeb(ctx, cfg, c, out, ready)
	case "login":
		fmt.Fprintln(out, "Authentication succeeded. No data tunnel has been established.")
		return nil
	case "check":
		if cfg.Target == "" {
			return errors.New("-target required in check mode")
		}
	}
	fmt.Fprintln(out, "Authentication succeeded; establishing VPN tunnel...")
	diag.Printf(ctx, "tunnel.begin")
	var tunnel *protocol.Tunnel
	var err error
	if ec, ok := c.(*easyconnect.Client); ok && ec.HasEnrollmentSession() {
		native, err := ec.OpenEnrolledTunnel(ctx, cfg.Username, cfg.Password)
		if err != nil {
			// The ordinary reconnect loop must not replay enrollment startup.
			return &stopReconnectError{err}
		}
		tunnel = ec.Transport(native)
	} else {
		tunnel, err = c.OpenTunnel(ctx)
		if err != nil {
			return err
		}
	}
	diag.Printf(ctx, "tunnel.connected")

	reportResources(ctx, cfg, c, tunnel, out)
	defer func() {
		tunnel.Close()
		// A data channel can fail concurrently with a server logout. Keep
		// the logout authoritative and preserve any cleanup error.
		if tunnel.SessionTerminated() && !errors.Is(resultErr, easyconnect.ErrSessionTerminated) {
			resultErr = errors.Join(resultErr, easyconnect.ErrSessionTerminated)
		}
	}()
	if tunnel.StartKeepAlive != nil && (cfg.Mode == "connect" || cfg.Mode == "socks" || cfg.Mode == "unified_socks") {
		tunnel.StartKeepAlive()
	}
	if _, ok := c.(*atrust.Client); ok {
		showWebApps(cfg, tunnel.ResourceInfo, out, false)
	}
	restricted := tunnel.Policy != nil && tunnel.Policy.Restricted()
	if !restricted {
		fmt.Fprintln(out, "VPN virtual IP:", tunnel.IP)
	}

	if cfg.Mode == "connect" || cfg.Mode == "plan" {
		return route.runSystemAccess(ctx, cfg, c, tunnel, restricted, out, ready)
	}
	return runProxyAccess(ctx, cfg, c, tunnel, restricted, out, ready)
}
