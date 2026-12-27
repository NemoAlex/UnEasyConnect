package client

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"uneasyconnect/internal/atrust"
	"uneasyconnect/internal/atrustref/client/atrust/auth"
	diag "uneasyconnect/internal/diagnostic"
	"uneasyconnect/internal/easyconnect"
	"uneasyconnect/internal/resourceinfo"
	"uneasyconnect/internal/socks5"
	"uneasyconnect/internal/systemtun"
	"uneasyconnect/internal/topsec"
	"uneasyconnect/internal/vpn"
)

func Run(ctx context.Context, args []string, out io.Writer) (result error) {
	diagnostic := ""
	if len(args) > 0 && args[0] == "debug" {
		if len(args) < 2 {
			return errors.New("usage: uneasyconnect debug {probe|login|apps|resources|routes|check} -config FILE")
		}
		diagnostic = args[1]
		args = args[2:]
		switch diagnostic {
		case "probe", "login", "apps", "resources", "routes", "check":
		default:
			return errors.New("unknown debug command; use probe, login, apps, resources, routes or check")
		}
	}
	f := flag.NewFlagSet("uneasyconnect", flag.ContinueOnError)
	f.SetOutput(out)
	f.Usage = func() {
		fmt.Fprintln(out, "Usage: uneasyconnect -config FILE [-config FILE ...]\n       uneasyconnect debug {probe|login|apps|resources|routes|check} -config FILE")
		f.PrintDefaults()
	}
	var search string
	if diagnostic == "resources" {
		f.StringVar(&search, "search", "", "filter gateway resources by keyword")
	}
	var summary bool
	if diagnostic == "probe" {
		f.BoolVar(&summary, "summary", false, "show a readable gateway compatibility summary")
	}
	var checkURL string
	var checkInsecure bool
	if diagnostic == "check" {
		f.StringVar(&checkURL, "url", "", "required HTTP(S) target")
		f.BoolVar(&checkInsecure, "insecure", false, "skip target certificate verification (gateway uses configuration)")
	}

	captchaMode := f.String("captcha", "web", "CLI captcha mode: web or terminal")
	debugPath := f.String("debug-log", "", "write only shareable DEBUG diagnostics to a new file (default stderr)")
	gatewaySettings := f.String("socks-settings", "", "global unified SOCKS5 gateway YAML file")
	var paths []string
	f.Func("config", "YAML configuration file (repeat for multiple connections)", func(path string) error { paths = append(paths, path); return nil })
	if err := f.Parse(args); err != nil {
		return err
	}
	switch *captchaMode {
	case "web":
	case "terminal":
		ctx = withCaptchaTerminal(ctx)
	default:
		return errors.New("-captcha must be web or terminal")
	}
	if f.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	if len(paths) == 0 {
		return errors.New("-config is required; no default configuration file")
	}
	if len(paths) > 1 && diagnostic != "" {
		return errors.New("debug requires exactly one -config")
	}
	sink := os.Stderr
	if *debugPath != "" {
		file, err := os.OpenFile(*debugPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return fmt.Errorf("创建诊断日志失败，请指定新文件：%w", err)
		}
		defer func() {
			if err := file.Close(); err != nil {
				result = errors.Join(result, err)
			}
		}()
		sink = file
	}
	var failed atomic.Bool
	ctx = diag.WithSink(ctx, func(line string) {
		if _, err := fmt.Fprintln(sink, line); err != nil && *debugPath != "" && failed.CompareAndSwap(false, true) {
			fmt.Fprintln(os.Stderr, "无法继续写入报障日志，请检查可用空间。")
		}
	})
	if *gatewaySettings != "" {
		if _, err := os.Stat(*gatewaySettings); err != nil {
			return err
		}
	}
	m := &Manager{GatewaySettingsPath: *gatewaySettings}
	if len(paths) > 1 {
		return m.runMany(ctx, paths, out)
	}
	if diagnostic == "" {
		return m.Connect(ctx, paths[0], out, nil)
	}
	cfg, err := loadRuntime(ctx, paths[0], diagnostic, checkURL, checkInsecure, nil)
	ctx = diag.Start(ctx, cfg.Protocol)
	if err != nil {
		diag.Printf(ctx, "config.load result=%s", diag.Result(err))
		return err
	}
	cfg.probeSummary = summary
	cfg.resourceSearch = search
	err = connect(ctx, cfg, paths[0], out, nil)
	diag.Printf(ctx, "session.end result=%s", diag.Result(err))
	return err
}

var defaultManager Manager

// Connect runs one VPN session and its automatic retries. The observer receives
// true after the tunnel is ready and false while waiting for a new session.
func Connect(ctx context.Context, path string, out io.Writer, observe func(bool)) error {
	return defaultManager.Connect(ctx, path, out, func(ready bool, _ string) {
		if observe != nil {
			observe(ready)
		}
	})
}

func connect(ctx context.Context, cfg Config, path string, out io.Writer, observe func(bool)) error {
	if len(cfg.resolved) > 0 {
		diag.Printf(ctx, "config dynamic=true")
	} else {
		diag.Printf(ctx, "config mode=%s outbound=%s verify=%t pinned=%t custom_ca=%t client_cert=%t reconnect=%t timeout=%s", cfg.Mode, cfg.Outbound, !cfg.Insecure, len(cfg.fingerprints) > 0, cfg.CA != "", cfg.ClientCert != "", cfg.Reconnect, cfg.Timeout)
	}
	if err := cfg.prepareSPA(ctx, nil); err != nil {
		return err
	}
	attempt := 0
	return superviseSessions(ctx, cfg.TopsecMethod == "" && cfg.ATrustMethod == "" && !cfg.CertLogin && cfg.Reconnect && (cfg.Mode == "connect" || cfg.Mode == "socks" || cfg.Mode == "unified_socks" || cfg.Mode == "web"), out,
		func(ctx context.Context, reconnecting bool, ready func()) (result error) {
			defer func() { result = cfg.maskSourceError(result) }()
			if reconnecting && cfg.session != nil {
				cfg.session.beginRetry()
			}
			attempt++
			start := time.Now()
			diag.Printf(ctx, "attempt.begin n=%d reconnecting=%t", attempt, reconnecting)
			started := false
			onReady := func() {
				started = true
				diag.Printf(ctx, "connection.ready elapsed_ms=%d", time.Since(start).Milliseconds())
				ready()
				if observe != nil {
					observe(true)
				}
			}
			for {
				var err error
				if cfg.Outbound == "ssh" {
					err = runSSH(ctx, &cfg, path, out, reconnecting, onReady)
				} else {
					err = runConfigured(ctx, &cfg, path, out, reconnecting, onReady)
				}
				diag.Printf(ctx, "attempt.end n=%d ready=%t result=%s", attempt, started, diag.Result(err))
				// Never offer to pin an unrelated debug check target or replay an established session.
				if err == nil || started || reconnecting || cfg.Mode == "check" || cfg.editorProbe || ctx.Err() != nil {
					return err
				}
				if err = cfg.confirmGateway(ctx, err); err != nil {
					// Do not replay the initial interactive login if its outcome is unknown.
					if cfg.Protocol != "easyconnect" {
						return &stopReconnectError{err}
					}
					return err
				}
			}
		}, func(ctx context.Context, d time.Duration) error {
			if observe != nil {
				observe(false)
			}
			diag.Printf(ctx, "reconnect.wait delay_ms=%d", d.Milliseconds())
			return waitReconnect(ctx, d)
		}, time.Now)
}

func runConfigured(ctx context.Context, cfg *Config, configPath string, out io.Writer, reconnecting bool, ready func()) error {
	var err error
	server, proxy, mode := &cfg.Server, &cfg.Proxy, &cfg.Mode
	directValue := cfg.Outbound == "direct"
	direct := &directValue
	insecure := cfg.Insecure
	duration, _ := time.ParseDuration(cfg.Timeout)
	timeout := &duration
	if *mode == "connect" && (cfg.session == nil || cfg.session.openTUN == nil) {
		if err := systemtun.CheckSupport(); err != nil {
			return err
		}
	}
	var d easyconnect.Dialer
	if *direct {
		d = cfg.session.dialer(*timeout)
	} else {
		proxyDialer, err := socks5.New(*proxy, *timeout)
		if err != nil {
			return err
		}
		proxyDialer.Underlay = cfg.session.dialer(*timeout)
		d = proxyDialer
	}
	opts := easyconnect.Options{Server: *server, Dialer: d, Timeout: *timeout, Insecure: insecure, Fingerprints: cfg.fingerprints}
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
		opts.ChallengeHandler = func(context.Context, easyconnect.Challenge) (string, error) {
			return "", errors.New("automatic reconnect requires additional authentication; reconnect manually")
		}
	}
	if *mode != "probe" {
		if err := cfg.loginValues(ctx); err != nil {
			return &stopReconnectError{err}
		}
	}
	opts.TOTPSecret = cfg.TOTPSecret
	opts.TOTPProvider = cfg.otpProvider()
	opts.HID = cfg.EasyConnectHID
	opts.CertificateLogin = cfg.CertLogin
	if insecure {
		fmt.Fprintln(os.Stderr, "Gateway TLS certificate verification disabled (connection.tls.verify: false).")
	}
	if cfg.Protocol == "topsec" && *mode == "probe" {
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
	headless := (cfg.session == nil || cfg.session.manager.ChallengeUI == nil) && !isInteractiveTerminal()
	var c vpnClient
	if cfg.Protocol == "topsec" {
		opts.NonInteractive = reconnecting || headless
		var tc *topsec.Client
		var id string
		tc, err = topsec.NewWithMethod(opts, cfg.TopsecMethod)
		if err == nil {
			id, err = persistentDeviceID(cfg.TopsecDeviceID, configPath, ".topsec-device-id")
			if err == nil {
				err = tc.SetDeviceID(id)
			}
		}
		if err != nil {
			if tc != nil {
				tc.Close()
			}
			return err
		}
		cfg.TopsecDeviceID = id
		c = &topsecCLI{Client: tc, caPEM: caPEM, cfg: cfg, reconnecting: reconnecting}
	} else if cfg.Protocol == "atrust" {
		if headless {
			opts.NonInteractive = true
		}
		allowRadius := reconnecting && cfg.session != nil && cfg.session.retrying && cfg.session.manager.ChallengeUI != nil
		if allowRadius {
			opts.ChallengeHandler = cfg.challenge
		}
		var id string
		if *mode != "probe" {
			id, err = persistentDeviceID(cfg.ATrustDeviceID, configPath, ".atrust-device-id")
			if err != nil {
				return fmt.Errorf("读取或保存 aTrust 设备 ID 失败: %w", err)
			}
			cfg.ATrustDeviceID = id
		} else {
			id, err = cfg.spaProbeDevice(configPath)
			if err != nil {
				return err
			}
		}
		var ac *atrust.Client
		ac, err = atrust.New(opts, cfg.ATrustDomain, id)
		if err == nil && cfg.spaAddress != "" {
			err = cfg.enableSPA(ac, configPath, id, *mode == "probe")
		}
		if err == nil {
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
				ac.PasswordChange = &auth.PasswordChange{Old: cfg.Password, Prompt: func(policy auth.PasswordPolicy) (string, string, error) {
					return cfg.requestCredentials(ctx, PasswordRequest{
						Username: cfg.Username, old: cfg.Password, Rename: policy.Rename,
						MinLength: policy.MinLength, Message: policy.Message,
					})
				}, Saved: cfg.credentialsChanged}
			}
		}
		c = ac
	} else {
		// A headless CLI can still solve image challenges through the web page.
		opts.DisableSMS = headless
		c, err = easyconnect.New(opts)
	}
	if err != nil {
		return err
	}
	defer c.Close()
	if *mode == "probe" {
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
	return runClientSession(ctx, cfg, c, out, reconnecting, ready)
}

func runClientSession(ctx context.Context, cfg *Config, c vpnClient, out io.Writer, reconnecting bool, ready func()) (resultErr error) {
	server, proxy, mode := &cfg.Server, &cfg.Proxy, &cfg.Mode
	directValue := cfg.Outbound == "direct"
	direct := &directValue
	user := &cfg.Username
	listen, routes, domains := &cfg.Listen, &cfg.Routes, &cfg.DNSDomains
	exclude, dns, target := &cfg.Exclude, &cfg.DNS, &cfg.Target
	targetInsecure := &cfg.TargetInsecure
	duration, _ := time.ParseDuration(cfg.Timeout)
	timeout := &duration
	password := cfg.Password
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
			loginErr = ec.Login(ctx, *user, password)
		} else {
			loginErr = loginInteractivePassword(ctx, ec, cfg)
		}
	} else {
		loginErr = c.Login(ctx, *user, password)
	}
	diag.Printf(ctx, "login.end elapsed_ms=%d result=%s", time.Since(loginStart).Milliseconds(), diag.Result(loginErr))
	cfg.closeCaptchaWeb(loginErr == nil)
	if err := loginErr; err != nil {
		if errors.Is(err, auth.ErrPasswordChange) || errors.Is(err, easyconnect.ErrLoginUnconfirmed) || errors.Is(err, topsec.ErrLoginUnconfirmed) {
			return &stopReconnectError{err}
		}
		// A lost response to an authentication POST may hide a successful submission.
		var requestErr *url.Error
		if reconnecting && cfg.Protocol == "atrust" && errors.As(err, &requestErr) && strings.EqualFold(requestErr.Op, http.MethodPost) {
			return &stopReconnectError{fmt.Errorf("aTrust 登录结果未确认，请手动连接: %w", err)}
		}
		return err
	}
	if ec, ok := c.(*easyconnect.Client); ok && (*mode == "connect" || *mode == "socks" || *mode == "unified_socks") {
		// Registered before the tunnel cleanup so all session-switch workers
		// have stopped by the time we use the latest session cookie.
		defer func() {
			if ctx.Err() != context.Canceled || errors.Is(context.Cause(ctx), errSSHExited) || errors.Is(resultErr, easyconnect.ErrSessionTerminated) {
				return
			}
			if err := ec.Logout(ctx); err != nil {
				fmt.Fprintln(out, "EasyConnect 已断开，网关未确认注销。")
			}
		}()
	}
	if ac, ok := c.(*atrust.Client); ok {
		// Reconnects reuse the selected domain even if saving was declined.
		cfg.ATrustDomain = ac.LoginDomain()
		if cfg.unified != nil && ac.LoginUsername() != cfg.Username {
			return &stopReconnectError{errors.New("统一入口账号与网关返回的账号不一致")}
		}
		if ac.ReusedLogin() && (cfg.unified != nil || cfg.session != nil && cfg.session.change != nil) {
			return &stopReconnectError{errors.New("网关复用了已有会话，无法确认认证域，请退出原会话后重试")}
		}
		cfg.domainPinned = !ac.ReusedLogin()
		ready = cfg.domainReady(ctx, ac, out, reconnecting, ready)
	}
	if *mode == "resources" {
		provider, ok := c.(interface {
			ResourceCatalog(context.Context) ([]resourceinfo.Entry, error)
		})
		if !ok {
			return errors.New("当前协议不支持查询资源目录")
		}
		items, err := provider.ResourceCatalog(ctx)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(resourceinfo.Filter(items, cfg.resourceSearch))
	}
	if *mode == "apps" || *mode == "web" {
		ac, ok := c.(*atrust.Client)
		if !ok {
			return errors.New("网页应用仅适用于 aTrust")
		}
		apps, entries, err := ac.Applications()
		if err != nil {
			return err
		}
		if *mode == "apps" {
			return json.NewEncoder(out).Encode(apps)
		}
		if !slices.ContainsFunc(entries, func(e resourceinfo.Entry) bool {
			return (e.Type == "WEB" || e.Type == "TP-WEB-7") && e.BrowserURL != ""
		}) {
			return errors.New("网关没有可用的 HTTPS 网页应用")
		}
		if err := ac.StartOnline(ctx); err != nil {
			return err
		}
		showWebApps(cfg, entries, out, true)
		fmt.Fprintln(out, "网页应用会话已连接，未启动 TUN 或 SOCKS5。浏览器可能需要单独登录。")
		ready()
		keepalive := newKeepaliveTimer(c)
		defer keepalive.stop()
		for {
			select {
			case <-ctx.Done():
				return nil
			case <-keepalive.spaTicks:
				if err := keepalive.checkSPA(ctx, io.Discard); err != nil {
					return err
				}
			case <-keepalive.ticks:
				if err := keepalive.check(ctx, io.Discard); err != nil {
					return err
				}
			}
		}
	}
	if *mode == "login" {
		fmt.Fprintln(out, "Authentication succeeded. No data tunnel has been established.")
		return nil
	}
	if *mode == "check" && *target == "" {
		return errors.New("-target required in check mode")
	}
	fmt.Fprintln(out, "Authentication succeeded; establishing VPN tunnel...")
	diag.Printf(ctx, "tunnel.begin")
	var tunnel *easyconnect.Tunnel
	var err error
	if ec, ok := c.(*easyconnect.Client); ok && ec.HasEnrollmentSession() {
		tunnel, err = ec.OpenEnrolledTunnel(ctx, cfg.Username, cfg.Password)
		if err != nil {
			// The ordinary reconnect loop must not replay enrollment startup.
			return &stopReconnectError{err}
		}
	} else {
		tunnel, err = c.OpenTunnel(ctx)
		if err != nil {
			return err
		}
	}
	diag.Printf(ctx, "tunnel.connected")
	if cfg.session != nil && cfg.session.manager.OnResources != nil {
		if tc, ok := c.(*topsecCLI); ok {
			// The optional portal is independent of the connected data channel.
			// Do not query it for regular CLI connections or retry the login on failure.
			query, cancel := context.WithTimeout(ctx, 3*time.Second)
			items, queryErr := tc.ResourceCatalog(query)
			cancel()
			diag.Printf(ctx, "topsec.resources count=%d result=%s", len(items), diag.Result(queryErr))
			if queryErr != nil {
				fmt.Fprintln(out, "TopSAP 门户资源列表读取失败，VPN 连接不受影响。")
			} else {
				tunnel.ResourceInfo = items
			}
		}
		if tunnel.ResourceInfo != nil {
			cfg.session.manager.OnResources(cfg.profilePath, tunnel.ResourceInfo)
		}
	}
	defer func() {
		tunnel.Close()
		// A data channel can fail concurrently with a server logout. Keep
		// the logout authoritative and preserve any cleanup error.
		if tunnel.SessionTerminated() && !errors.Is(resultErr, easyconnect.ErrSessionTerminated) {
			resultErr = errors.Join(resultErr, easyconnect.ErrSessionTerminated)
		}
	}()
	if ec, ok := c.(*easyconnect.Client); ok && (*mode == "connect" || *mode == "socks" || *mode == "unified_socks") {
		ec.StartKeepAlive(tunnel)
	}
	if _, ok := c.(*atrust.Client); ok {
		showWebApps(cfg, tunnel.ResourceInfo, out, false)
	}
	restricted := tunnel.Policy != nil && tunnel.Policy.Restricted()
	if !restricted {
		fmt.Fprintln(out, "VPN virtual IP:", tunnel.IP)
	}
	if *mode == "connect" || *mode == "plan" {
		underlay := *proxy
		if *direct {
			underlay = *server
		}
		p, err := tunPlan(ctx, c, *routes, *dns, *domains, *exclude, underlay, cfg.sshFirstHop...)
		if err != nil {
			return err
		}
		if *direct {
			if nodes, ok := c.(interface{ UnderlayEndpoints() []string }); ok {
				for _, endpoint := range nodes.UnderlayEndpoints() {
					ips, e := underlayIPs(ctx, endpoint)
					if e != nil {
						return e
					}
					p.Exclude = append(p.Exclude, ips...)
				}
			}
		}
		if restricted {
			if err := checkPolicyDNS(ctx, tunnel.Policy, p.DNS); err != nil {
				return err
			}
			p.Guarded = tunnel.Policy.RestrictedAddresses()
		}
		p, err = cfg.session.finalizeTUNPlan(ctx, tunnel.IP, p)
		if err != nil {
			return err
		}
		diag.Printf(ctx, "tun.plan routes=%d excluded=%d dns=%d", len(p.Routes), len(p.Exclude), len(p.DNS))
		if *mode == "plan" {
			p.Guarded = nil // Transport metadata for the TUN helper only.
			return json.NewEncoder(out).Encode(p)
		}
		return runTUN(ctx, c, tunnel, p, cfg.Hosts, out, ready, cfg.session)
	}
	// Resource discovery is best-effort here, as before: manual DNS and hosts
	// remain usable when another protocol cannot supply automatic resources.
	resources, resourceErr := networkResources(c, false)
	diag.Printf(ctx, "resources dns=%d hosts=%d result=%s", len(resources.DNS), len(resources.Hosts), diag.Result(resourceErr))
	var dnsIPs []netip.Addr
	if *dns == "auto" {
		dnsIPs = resources.DNS
	} else if *dns != "" {
		for _, value := range strings.Split(*dns, ",") {
			addr, err := netip.ParseAddr(strings.TrimSpace(value))
			if err != nil {
				return errors.New("invalid DNS server IP")
			}
			dnsIPs = append(dnsIPs, addr)
		}
	}
	if tunnel.Policy != nil {
		if err := checkPolicyDNS(ctx, tunnel.Policy, dnsIPs); err != nil {
			return err
		}
		tunnel.Policy.SetDNS(dnsIPs)
	}
	network, err := vpn.New(tunnel, dnsIPs, resources.Hosts, cfg.Hosts)
	if err != nil {
		return &stopReconnectError{err}
	}
	defer network.Close()
	if *mode == "socks" || *mode == "unified_socks" {
		if ac, ok := c.(*atrust.Client); ok {
			if err := ac.StartOnline(ctx); err != nil {
				return err
			}
		}
		var result chan error
		runCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		var unifiedDone <-chan struct{}
		if cfg.unified != nil {
			if err := cfg.session.joinUnified(cfg); err != nil {
				return &stopReconnectError{err}
			}
			unifiedDone = cfg.session.hub.done
			var match func(string, uint16) bool
			if ac, ok := c.(*atrust.Client); ok {
				match = ac.TCPMatcher()
			} else if tunnel.Policy != nil {
				match = tunnel.Policy.TCPMatcher()
			} else {
				return &stopReconnectError{errors.New("统一入口缺少网关授权策略")}
			}
			hosts := cfg.Hosts
			allowed := func(host string, port uint16) bool { return len(hosts[host]) == 0 && match(host, port) }
			defer cfg.session.hub.publish(runCtx, cfg.unifiedOwner(), network, allowed)()
			fmt.Fprintln(out, "VPN ready; 统一 SOCKS5 网关:", cfg.Listen)
		} else {
			host, _, err := net.SplitHostPort(*listen)
			if err != nil || !net.ParseIP(host).IsLoopback() {
				return errors.New("-listen must use a loopback IP")
			}
			ln, err := net.Listen("tcp", *listen)
			diag.Printf(ctx, "socks.listen result=%s", diag.Result(err))
			if err != nil {
				return &stopReconnectError{err}
			}
			defer ln.Close()
			if err := cfg.session.reserveListener(ln.Addr().String()); err != nil {
				return &stopReconnectError{err}
			}
			cfg.Listen = ln.Addr().String()

			result = make(chan error, 1)
			go func() { defer close(result); result <- socks5.Serve(runCtx, ln, network) }()
			defer func() { cancel(); <-result }()
			if cfg.sources["network.socks_listen"].present() {
				fmt.Fprintln(out, "VPN ready; 独立 SOCKS5 listening")
			} else {
				fmt.Fprintln(out, "VPN ready; 独立 SOCKS5:", ln.Addr())
			}
		}
		if restricted {
			fmt.Fprintln(out, restrictedNotice)
		}
		ready()
		keepalive := newKeepaliveTimer(c)
		defer keepalive.stop()
		for {
			select {
			case <-ctx.Done():
				return nil
			case <-unifiedDone:
				return &stopReconnectError{fmt.Errorf("统一 SOCKS5 网关监听停止: %w", cfg.session.hub.serveErr)}
			case err := <-network.Errors():
				return fmt.Errorf("VPN data channel closed: %w", err)
			case err := <-tunnel.SessionErrors():
				return err
			case err := <-result:
				return err
			case <-keepalive.spaTicks:
				if err := keepalive.checkSPA(ctx, out); err != nil {
					return fmt.Errorf("VPN keepalive: %w", err)
				}
			case <-keepalive.ticks:
				if err := keepalive.check(ctx, out); err != nil {
					return fmt.Errorf("VPN keepalive: %w", err)
				}
			}
		}
	}
	transport := &http.Transport{DialContext: network.DialContext, TLSClientConfig: &tls.Config{InsecureSkipVerify: *targetInsecure}, TLSHandshakeTimeout: *timeout}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: *timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, "GET", *target, nil)
	if err != nil {
		return err
	}
	response, err := diag.Do(ctx, client, req)
	if err != nil {
		select {
		case tunnelErr := <-network.Errors():
			return fmt.Errorf("VPN data channel: %w", tunnelErr)
		default:
			return err
		}
	}
	defer response.Body.Close()
	b, err := io.ReadAll(io.LimitReader(response.Body, 4096))
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "VPN target HTTP status: %d; content-type: %s; sampled bytes: %d\n", response.StatusCode, response.Header.Get("Content-Type"), len(b))
	return nil
}

const restrictedNotice = "部分资源受限，仅允许访问策略明确授权的端口。"

func checkPolicyDNS(ctx context.Context, policy *easyconnect.ResourcePolicy, ips []netip.Addr) error {
	for _, ip := range ips {
		if policy.RestrictedDNS([]netip.Addr{ip}) {
			diag.Printf(ctx, "easyconnect.policy result=failed reason=restricted_dns ip=%s", ip.Unmap())
			return &stopReconnectError{fmt.Errorf("VPN 限制了 %s 可用的端口，无法将它用作 DNS 服务器。请检查 DNS 设置。", ip.Unmap())}
		}
	}
	return nil
}

type vpnClient interface {
	Close()
	Login(context.Context, string, string) error
	OpenTunnel(context.Context) (*easyconnect.Tunnel, error)
	Resources() (easyconnect.Resources, error)
}

func showWebApps(cfg *Config, entries []resourceinfo.Entry, out io.Writer, webOnly bool) int {
	var links []resourceinfo.Entry
	for _, e := range entries {
		if (e.Type == "WEB" || e.Type == "TP-WEB-7") && e.BrowserURL != "" {
			links = append(links, e)
		}
	}
	if cfg.session != nil && (cfg.session.manager.OnResources != nil || cfg.session.manager.OnWebApps != nil) {
		m := cfg.session.manager
		if webOnly && m.OnResources != nil {
			m.OnResources(cfg.profilePath, links)
		}
		if m.OnWebApps != nil {
			apps := make([]WebApplication, 0, len(links))
			for _, e := range links {
				apps = append(apps, WebApplication{e.Name, e.BrowserURL})
			}
			m.OnWebApps(cfg.profilePath, apps)
		}
	} else if webOnly {
		for _, e := range links {
			fmt.Fprintf(out, "%s  %s\n", e.Name, e.BrowserURL)
		}
	} else if len(links) > 0 {
		fmt.Fprintf(out, "网关下发了 %d 个 HTTPS 应用，可通过 debug apps 查看。\n", len(links))
	}
	return len(links)
}
