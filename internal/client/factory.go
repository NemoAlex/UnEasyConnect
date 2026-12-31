package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"time"

	"uneasyconnect/internal/atrust"
	diag "uneasyconnect/internal/diagnostic"
	"uneasyconnect/internal/easyconnect"
	"uneasyconnect/internal/protocol"
	"uneasyconnect/internal/socks5"
	"uneasyconnect/internal/systemtun"
	"uneasyconnect/internal/topsec"
)

// outboundPath is owned by one attempt. An SSH dialer and its first
// hop never overwrite the configured proxy or survive into the next retry.
type outboundPath struct {
	proxy    string
	ssh      protocol.Dialer
	firstHop []netip.Addr
}

func runConfigured(ctx context.Context, cfg *Config, path string, out io.Writer, reconnecting bool, ready func()) error {
	return (outboundPath{proxy: cfg.Proxy}).run(ctx, cfg, path, out, reconnecting, ready)
}

func (route outboundPath) run(ctx context.Context, cfg *Config, configPath string, out io.Writer, reconnecting bool, ready func()) error {
	timeout, _ := time.ParseDuration(cfg.Timeout)
	if cfg.Mode == "connect" && (cfg.session == nil || cfg.session.openTUN == nil) {
		if err := systemtun.CheckSupport(); err != nil {
			return err
		}
	}
	var d protocol.Dialer
	if route.ssh != nil {
		d = route.ssh
	} else if cfg.Outbound == "direct" {
		d = cfg.session.dialer(timeout)
	} else {
		proxyDialer, err := socks5.New(route.proxy, timeout)
		if err != nil {
			return err
		}
		proxyDialer.Underlay = cfg.session.dialer(timeout)
		d = proxyDialer
	}
	opts := protocol.Options{Server: cfg.Server, Dialer: d, Timeout: timeout, Insecure: cfg.Insecure, Fingerprints: cfg.fingerprints}
	caPEM, err := cfg.loadTLSFiles(&opts)
	diag.Printf(ctx, "tls.setup result=%s", diag.Result(err))
	if err != nil {
		return err
	}
	opts.ChallengeHandler = cfg.challenge
	defer cfg.closeCaptchaWeb(false)
	if reconnecting {
		if err := cfg.refreshSPA(ctx); err != nil {
			return &stopReconnectError{err}
		}
		opts.NonInteractive = true
		opts.ChallengeHandler = func(context.Context, protocol.Challenge) (string, error) {
			return "", errors.New("automatic reconnect requires additional authentication; reconnect manually")
		}
	}
	if cfg.Mode != "probe" {
		if !reconnecting {
			if err := MigrateLocalData(configPath); err != nil {
				return &stopReconnectError{fmt.Errorf("迁移本地数据失败: %w", err)}
			}
		}
		if err := cfg.loginValues(ctx); err != nil {
			return &stopReconnectError{err}
		}
	}
	opts.TOTPSecret = cfg.TOTPSecret
	opts.TOTPProvider = cfg.otpProvider()
	opts.HID = cfg.EasyConnectHID
	opts.CertificateLogin = cfg.CertLogin
	if cfg.Insecure {
		fmt.Fprintln(os.Stderr, "VPN server TLS certificate verification disabled (connection.tls.verify: false).")
	}
	if cfg.Protocol == "topsec" && cfg.Mode == "probe" {
		c, err := topsec.NewWithMethod(opts, cfg.TopsecMethod)
		if err != nil {
			return err
		}
		defer c.Close()
		result, err := c.Probe(ctx)
		if err != nil {
			return err
		}
		return writeProbe(out, cfg, result)
	}

	c, err := newProtocolClient(ctx, cfg, configPath, opts, caPEM, reconnecting)
	if err != nil {
		return err
	}
	defer c.Close()
	if cfg.Mode == "probe" {
		diag.Printf(ctx, "probe.begin")
		var result any
		var err error
		switch v := c.(type) {
		case *atrust.Client:
			result, err = v.Probe(ctx)
		case *easyconnect.Client:
			result, err = v.Probe(ctx)
		}
		if err != nil {
			return err
		}
		return writeProbe(out, cfg, result)
	}
	return route.runClientSession(ctx, cfg, c, out, reconnecting, ready)
}

func newProtocolClient(ctx context.Context, cfg *Config, configPath string, opts protocol.Options, caPEM []byte, reconnecting bool) (vpnClient, error) {
	headless := (cfg.session == nil || cfg.session.manager.ChallengeUI == nil) && !isInteractiveTerminal()
	switch cfg.Protocol {
	case "topsec":
		opts.NonInteractive = reconnecting || headless
		tc, err := topsec.NewWithMethod(opts, cfg.TopsecMethod)
		if err != nil {
			return nil, err
		}
		id, err := persistentDeviceID(cfg.TopsecDeviceID, configPath, LocalTopsecID)
		if err == nil {
			err = tc.SetDeviceID(id)
		}
		if err != nil {
			tc.Close()
			return nil, err
		}
		cfg.TopsecDeviceID = id
		return &topsecCLI{Client: tc, caPEM: caPEM, cfg: cfg, reconnecting: reconnecting}, nil
	case "atrust":
		opts.NonInteractive = opts.NonInteractive || headless
		return newATrustClient(ctx, cfg, configPath, opts, reconnecting)
	default:
		// A headless CLI can still solve image challenges through the web page.
		opts.DisableSMS = headless
		ec, err := easyconnect.New(opts)
		if err != nil {
			return nil, err
		}
		return ec, nil
	}
}

func newATrustClient(ctx context.Context, cfg *Config, configPath string, opts protocol.Options, reconnecting bool) (vpnClient, error) {
	var err error
	allowRadius := reconnecting && cfg.session != nil && cfg.session.retrying && cfg.session.manager.ChallengeUI != nil
	if allowRadius {
		opts.ChallengeHandler = cfg.challenge
	}
	var id string
	if cfg.Mode != "probe" {
		id, err = persistentDeviceID(cfg.ATrustDeviceID, configPath, LocalATrustID)
		if err != nil {
			return nil, fmt.Errorf("读取或保存 aTrust 设备 ID 失败: %w", err)
		}
		cfg.ATrustDeviceID = id
	} else {
		id, err = cfg.spaProbeDevice(configPath)
		if err != nil {
			return nil, err
		}
	}
	ac, err := atrust.New(opts, cfg.ATrustDomain, id)
	if err != nil {
		return nil, err
	}
	if cfg.Mode != "probe" && !opts.Insecure {
		var mgr *Manager
		if cfg.session != nil {
			mgr = cfg.session.manager
		}
		ac.SetCookieStoreFactory(func(user, domain, method string) atrust.CookieStore {
			return openATrustCookieStore(mgr, configPath, opts.Server, id, user, domain, method)
		})
	}
	if cfg.spaAddress != "" {
		if err := cfg.enableSPA(ac, configPath, id, cfg.Mode == "probe"); err != nil {
			ac.Close()
			return nil, err
		}
	}
	ac.SetTunnelFingerprints(cfg.tunnelPins)
	if !reconnecting && cfg.Mode != "check" && !cfg.certificateConfirmed {
		ac.ConfirmTunnelCertificates = func(ctx context.Context, failure error) error {
			if err := cfg.confirmGateway(ctx, failure); err != nil {
				// The outer connection loop must not offer the same certificates again.
				return &stopReconnectError{err}
			}
			ac.SetTunnelFingerprints(cfg.tunnelPins)
			return nil
		}
	}
	ac.SetLoginMethod(cfg.ATrustMethod)
	ac.PinDomain = cfg.domainPinned
	ac.AllowRememberDomain = !reconnecting && cfg.canRememberDomain()
	ac.SetCaptchaType(cfg.ATrustCaptcha)
	ac.AllowRadius = allowRadius
	ac.AllowWebCaptcha = opts.NonInteractive && !reconnecting && !useTerminalCaptcha(ctx)
	if cfg.ATrustMethod == "" && !reconnecting && !opts.NonInteractive {
		ac.PasswordChange = &atrust.PasswordChange{Old: cfg.Password, Prompt: func(policy atrust.PasswordPolicy) (string, string, error) {
			return cfg.requestCredentials(ctx, PasswordRequest{
				Username: cfg.Username, old: cfg.Password, Rename: policy.Rename,
				MinLength: policy.MinLength, Message: policy.Message,
			})
		}, Saved: cfg.credentialsChanged}
	}
	return ac, nil
}
