// Package atrust adapts the pinned zju-connect aTrust protocol to UnEasyConnect.
package atrust

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	ref "uneasyconnect/internal/atrustref/client/atrust"
	"uneasyconnect/internal/atrustref/client/atrust/auth"
	"uneasyconnect/internal/atrustref/client/authchallenge"
	"uneasyconnect/internal/browserlogin"
	"uneasyconnect/internal/diagnostic"
	"uneasyconnect/internal/protocol"
)

type transport struct {
	spa interface {
		protocol.Dialer
		KnockContext(context.Context, string) error
	}
	spaGateway string
	spaMu      sync.RWMutex
	spaRouted  func(netip.Addr) bool
	spaNodes   map[string]bool // Immutable once published. Route probes read concurrently.
	protocol.Dialer
	config     *tls.Config
	tunnelPins map[string]protocol.Fingerprints
}

func (d *transport) ExcludeIP(net.IP) {}

// A node exception never changes the portal's trust policy.
func (d *transport) TunnelTLSConfig(address string) *tls.Config {
	if d.config.InsecureSkipVerify && d.config.VerifyConnection == nil {
		return d.config
	}
	if pins := d.tunnelPins[address]; len(pins) > 0 {
		return (protocol.Options{Fingerprints: pins}).GatewayTLSConfig()
	}
	return d.config
}

func (c *Client) SetTunnelFingerprints(pins map[string]protocol.Fingerprints) {
	c.d.tunnelPins = pins
}

// CookieStore loads and persists non-session-auth gateway cookies across logins.
type CookieStore interface {
	Load(ctx context.Context) []auth.StoredCookie
	Save(ctx context.Context, cookies []auth.StoredCookie)
}

type Client struct {
	ConfirmTunnelCertificates func(context.Context, error) error
	AllowRememberDomain       bool
	PinDomain                 bool // Explicitly selected, including a gateway's empty default domain.
	domains                   []Domain

	captchaType     string
	AllowWebCaptcha bool // Permit image challenges only during non-interactive login.
	AllowRadius     bool // The gateway may have already sent the code during password login.
	PasswordChange  *auth.PasswordChange
	sessionMu       sync.Mutex
	activationCode  string
	installSeed     func(string) error
	openCookieStore func(user, domain, method string) CookieStore
	cookieStore     CookieStore
	diagCtx         context.Context
	spaWeb          *spaWebAccess
	spaPlan         spaKnockPlan // Session-local, protected by sessionMu.
	closed          bool
	opts            protocol.Options
	method          string
	domain          string
	rememberDomain  bool
	host            string
	port            int
	d               *transport
	session         *auth.Session
	core            *ref.Client
	tunOptions      ref.TUNOptions
	device          string
	login           auth.LoginResult
}

func New(o protocol.Options, domain, device string) (*Client, error) {
	u, portText, err := o.Validate()
	if err != nil {
		return nil, err
	}

	port, _ := strconv.Atoi(portText)
	return &Client{opts: o, device: device, domain: domain, host: u.Hostname(), port: port, d: &transport{Dialer: o.Dialer, config: o.GatewayTLSConfig()}}, nil
}
func (c *Client) newSession(ctx context.Context) *auth.Session {
	s := auth.NewSessionContext(ctx, net.JoinHostPort(c.host, strconv.Itoa(c.port)), nil, c.d.DialContext)
	s.ConfigureTLS(c.d.config, c.opts.Fingerprints)
	if c.d.SPAEnabled() {
		s.EnableSPA(c.host)
		s.EnableSPAActivation(c.activationCode, c.installSeed)
	}
	return s
}
func (c *Client) Probe(ctx context.Context) ([]auth.AuthInfo, error) {
	s := c.newSession(ctx)
	defer s.Close()
	if c.d.SPAEnabled() {
		if err := s.CheckSPAAccess(ctx); err != nil {
			return nil, err
		}
	}
	return s.GetAuthInfoList()
}
func (c *Client) challenges(ctx context.Context) authchallenge.Handler {
	return authchallenge.HandlerFuncs{
		ExternalLogin: func(ch authchallenge.ExternalLoginChallenge) (authchallenge.ExternalLoginResponse, error) {
			if c.opts.NonInteractive || c.opts.ChallengeHandler == nil {
				return authchallenge.ExternalLoginResponse{}, errors.New("aTrust 浏览器登录需要手动连接")
			}
			prompt := protocol.Challenge{Kind: string(ch.Kind), LoginURL: ch.LoginURL, Scan: ch.Scan}
			if ch.Kind == authchallenge.ExternalLoginCAS {
				gateway := net.JoinHostPort(c.host, strconv.Itoa(c.port))
				prompt.OpenCAS = func(ctx context.Context) (string, error) { return browserlogin.OpenCAS(ctx, ch.LoginURL, gateway) }
			}
			if c.method == "oauth2" {
				prompt.Message = "OAuth2 登录"
			}
			value, err := c.opts.ChallengeHandler(ctx, prompt)
			return authchallenge.ExternalLoginResponse{CallbackURL: strings.TrimSpace(value)}, err
		},
		TextCaptcha: func(ch authchallenge.TextCaptchaChallenge) (authchallenge.TextCaptchaResponse, error) {
			if (c.opts.NonInteractive && !c.AllowWebCaptcha) || c.opts.ChallengeHandler == nil {
				return authchallenge.TextCaptchaResponse{}, errors.New("aTrust 需要字符验证码，请手动连接")
			}
			code, err := c.opts.ChallengeHandler(ctx, protocol.Challenge{Kind: "captcha", Image: ch.Image, CanSwitchCaptcha: true})
			return authchallenge.TextCaptchaResponse{Code: code}, err
		},
		ClickCaptcha: func(ch authchallenge.ClickCaptchaChallenge) (authchallenge.ClickCaptchaResponse, error) {
			return c.clickCaptcha(ctx, ch.Image)
		},
		Code: func(ch authchallenge.CodeChallenge) (authchallenge.CodeResponse, error) {
			switch ch.Kind {
			case "alert", "test-device", "qrcode", authchallenge.CodeCustomToken, authchallenge.CodeBindTOTP, authchallenge.CodeSecondary, authchallenge.CodeTOTP, authchallenge.CodeSMS, authchallenge.CodeRadius, authchallenge.CodeDevice, authchallenge.CodeDeviceApply:
			default:
				return authchallenge.UnsupportedHandler{}.HandleCodeChallenge(ch)
			}
			canPrompt := !c.opts.NonInteractive || c.AllowRadius && ch.Kind == authchallenge.CodeRadius
			if c.opts.ChallengeHandler == nil || !canPrompt {
				return authchallenge.UnsupportedHandler{}.HandleCodeChallenge(ch)
			}
			if err := ctx.Err(); err != nil {
				return authchallenge.CodeResponse{}, err
			}
			prompt := protocol.Challenge{Message: ch.Message, CanRebindTOTP: ch.CanRebindTOTP, Image: ch.Image, Recipient: ch.Recipient, Kind: string(ch.Kind), Required: ch.Required}
			prompt.WaitForQR = ch.WaitForQR
			for _, item := range ch.Choices {
				prompt.Choices = append(prompt.Choices, displayLabel(item))
			}
			code, err := c.opts.ChallengeHandler(ctx, prompt)
			if err != nil {
				return authchallenge.CodeResponse{}, err
			}
			code = strings.TrimSpace(code)
			if code == "" {
				return authchallenge.CodeResponse{}, errors.New("未输入验证信息")
			}
			return authchallenge.CodeResponse{Code: code}, nil
		},
	}
}

// Gateway-provided labels are rendered in both a terminal and desktop controls.
func displayLabel(s string) string {
	return strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return ' '
		}
		return r
	}, s)
}

func LoginMethodName(kind string) string {
	switch kind {
	case "portal":
		return "官方浏览器交接"
	case "auth/one_key":
		return "官方一键登录"
	case "auth/dingtalk":
		return "钉钉（浏览器）"
	case "auth/govDingtalk":
		return "浙政钉（浏览器）"
	case "auth/feishu":
		return "飞书（浏览器）"
	case "auth/qywechat":
		return "企业微信（浏览器）"
	case "auth/qrcode":
		return "扫码登录"
	case "auth/cert":
		return "客户端证书"
	case "auth/oauth2":
		return "OAuth2（手动回调）"
	case "auth/psw":
		return "账号密码"
	case "auth/smsCheckCode":
		return "手机号短信"
	case "auth/cas":
		return "CAS"
	case "auth/httpsOauth2":
		return "自定义 HTTPS OAuth2（手动回调）"
	default:
		return displayLabel(kind) + "（未接入）"
	}
}

type loginTarget struct {
	domain, authID string
}

func (c *Client) chooseDomain(ctx context.Context, infos []auth.AuthInfo) (loginTarget, error) {
	kind := AuthType(c.method)
	var domains []loginTarget
	var labels []string
	seen := map[loginTarget]bool{}
	var entryErr error
	for _, item := range infos {
		key := loginTarget{domain: item.LoginDomain}
		// The next authConfig may reorder instances and will issue a fresh state.
		if auth.BrowserLogin(kind) {
			key.authID = item.AuthID
		}
		if item.AuthType != kind || (c.PinDomain || c.domain != "") && item.LoginDomain != c.domain {
			continue
		}
		if err := item.ExternalLoginError(); err != nil {
			entryErr = err
			continue
		}
		if seen[key] {
			if auth.BrowserLogin(kind) {
				return loginTarget{}, errors.New("aTrust 同域登录入口缺少唯一的 authId，请核对 VPN 服务器配置")
			}
			continue
		}
		seen[key] = true
		domains = append(domains, key)
		label := item.LoginDomain
		if item.AuthName != "" && item.AuthName != label {
			label = item.AuthName
			if item.LoginDomain != "" {
				label += " (" + item.LoginDomain + ")"
			}
		}
		if label == "" {
			label = "默认入口"
		}
		if c.AllowRememberDomain && key.domain == "" {
			label += "（仅本次）"
		}
		labels = append(labels, displayLabel(label))
	}
	if auth.BrowserLogin(kind) {
		diagnostic.Printf(ctx, "atrust.selection method=%s filtered=%t available=%d", diagnostic.Endpoint(kind), c.domain != "", len(domains))
	}
	switch len(domains) {
	case 0:
		if entryErr != nil {
			return loginTarget{}, entryErr
		}
		if c.PinDomain || c.domain != "" {
			return loginTarget{}, errors.New("未找到指定认证域下的登录入口，请重新检测 VPN 服务器")
		}
		var methods []string
		for _, info := range infos {
			name := LoginMethodName(info.AuthType)
			if !slices.Contains(methods, name) {
				methods = append(methods, name)
			}
		}
		if len(methods) == 0 {
			return loginTarget{}, errors.New("aTrust VPN 服务器未返回登录方式")
		}
		return loginTarget{}, errors.New("aTrust VPN 服务器未提供" + LoginMethodName(kind) + "登录，可用方式：" + strings.Join(methods, "、"))
	case 1:
		return domains[0], nil
	}
	if c.opts.NonInteractive || c.opts.ChallengeHandler == nil {
		return loginTarget{}, errors.New("多个认证域，请配置 vpn.atrust.auth_domain")
	}
	message := ""
	if auth.BrowserLogin(kind) {
		message = "请选择登录入口"
		counts := make(map[string]int, len(labels))
		for _, label := range labels {
			counts[label]++
		}
		for i, label := range labels {
			if counts[label] > 1 {
				labels[i] = label + " · " + strconv.Itoa(i+1)
			}
		}
	}
	ch := protocol.Challenge{Kind: "domain", Choices: labels, Required: 1, Message: message}
	// Multiple browser entries can share a single domain.
	if c.AllowRememberDomain && slices.ContainsFunc(domains[1:], func(d loginTarget) bool { return d.domain != domains[0].domain }) {
		c.rememberDomain = true
		ch.RememberDomain = &c.rememberDomain
	}
	answer, err := c.opts.ChallengeHandler(ctx, ch)
	if err != nil {
		return loginTarget{}, err
	}
	index, err := strconv.Atoi(strings.TrimSpace(answer))
	if err != nil || index < 1 || index > len(domains) {
		return loginTarget{}, errors.New("认证域选择无效")
	}
	return domains[index-1], nil
}

func AuthType(method string) string {
	switch method {
	case "", "password":
		return "auth/psw"
	case "sms":
		return "auth/smsCheckCode"
	case "cas":
		return "auth/cas"
	case "portal":
		return "portal"
	case "one_key":
		return "auth/one_key"
	case "dingtalk", "govDingtalk", "feishu", "qywechat", "cert", "qrcode", "oauth2":
		return "auth/" + method
	case "https_oauth2":
		return "auth/httpsOauth2"
	}
	return ""
}

func (c *Client) SetCaptchaType(mode string)   { c.captchaType = mode }
func (c *Client) SetLoginMethod(method string) { c.method = method }
func (c *Client) SetCookieStoreFactory(open func(user, domain, method string) CookieStore) {
	c.openCookieStore = open
}

// Do not attach previous state to discovery or to flows where the account is
// determined by the server, a browser, a QR code or a certificate.
func (c *Client) loadCookies(ctx context.Context, user, domain string) []auth.StoredCookie {
	if c.openCookieStore == nil || !c.d.verifiedGateway() || strings.TrimSpace(user) == "" {
		return nil
	}
	kind := AuthType(c.method)
	if kind != "auth/psw" && kind != "auth/smsCheckCode" {
		return nil
	}
	c.cookieStore = c.openCookieStore(user, domain, kind)
	if c.cookieStore == nil {
		return nil
	}
	original := c.cookieStore.Load(ctx)
	c.session.SetStoredCookies(original)
	return original
}

func (c *Client) saveCookies(ctx context.Context) {
	if c.cookieStore == nil || c.session == nil || !c.d.verifiedGateway() {
		return
	}
	if ctx == nil {
		ctx = c.diagCtx
	}
	c.cookieStore.Save(ctx, c.session.StoredCookies(false))
}

func (c *Client) Login(ctx context.Context, user, password string) error {
	if c.session != nil {
		return errors.New("aTrust client already used")
	}
	if c.method != "" && c.method != "password" && c.method != "cert" && (c.opts.NonInteractive || c.opts.ChallengeHandler == nil) {
		return errors.New("aTrust " + LoginMethodName(AuthType(c.method)) + "登录需要桌面版或交互式终端")
	}
	if AuthType(c.method) == "" {
		return errors.New("未知的 aTrust 登录方式")
	}
	b, err := hex.DecodeString(c.device)
	if err != nil || len(b) != 16 {
		return errors.New("invalid aTrust device ID")
	}
	c.diagCtx = ctx
	c.session = c.newSession(ctx)
	c.session.SetDeviceID(c.device)
	if c.d.SPAEnabled() {
		if err := c.session.CheckSPAAccess(ctx); err != nil {
			return err
		}
	}
	target := loginTarget{domain: c.domain}
	var selectedID *string
	browser := auth.BrowserLogin(AuthType(c.method))
	if browser || !c.PinDomain && target.domain == "" && c.method != "one_key" && c.method != "portal" {
		infos, err := c.session.GetAuthInfoList()
		if err != nil {
			return err
		}
		target, err = c.chooseDomain(ctx, infos)
		if err != nil {
			return err
		}
		if browser {
			selectedID = &target.authID
		}
	}
	method, err := auth.NewLoginMethod(auth.LoginMethodOptions{AuthType: AuthType(c.method), Username: user, Password: password, Phone: user, Domain: target.domain})
	if err != nil {
		return err
	}
	original := c.loadCookies(ctx, user, target.domain)
	result, err := c.session.Login(method, auth.LoginOptions{
		SelectedAuthID:  selectedID,
		OnAuthInfo:      c.collectDomains,
		CaptchaType:     c.captchaType,
		AllowWebCaptcha: c.AllowWebCaptcha && c.opts.ChallengeHandler != nil,
		AllowRadius:     c.AllowRadius && c.opts.ChallengeHandler != nil,
		PasswordChange:  c.PasswordChange, Certificate: c.opts.Certificate,
		DeviceID:         c.device,
		TOTPSecret:       c.opts.TOTPSecret,
		TOTPProvider:     c.opts.TOTPProvider,
		NonInteractive:   c.opts.NonInteractive || c.opts.ChallengeHandler == nil,
		ChallengeHandler: c.challenges(ctx),
	})
	if err == nil && result.Reused && c.cookieStore != nil && result.Username != user {
		// Do not accept, save or log out another account's server-side session.
		err = errors.New("aTrust 已有会话的账号与本次登录账号不一致")
	}
	if err != nil {
		// A rejected response can revoke existing cookies, but must not
		// publish new values or rotations from the failed attempt.
		if kept := c.session.UnrevokedCookies(original); len(kept) < len(original) {
			c.cookieStore.Save(ctx, kept)
		}
		return err
	}
	c.domain = target.domain
	c.login = result
	c.saveCookies(ctx)
	return nil
}

func (c *Client) LoginUsername() string { return c.login.Username }
func (c *Client) LoginDomain() string   { return c.domain }

func (c *Client) ShouldRememberDomain() bool {
	return c.rememberDomain && c.domain != "" && !c.login.Reused
}

// StartOnline runs the first round before publishing web links or reporting
// the VPN ready. For TUN, the caller has already installed route exclusions.
// Login-only, resource queries, tunnel checks and plans never call this.
func (c *Client) StartOnline(ctx context.Context) error {
	c.sessionMu.Lock()
	defer c.sessionMu.Unlock()
	if c.closed || c.session == nil || c.login.SID == "" {
		return errors.New("not authenticated")
	}
	if !c.d.SPAEnabled() || c.spaPlan.timer != nil {
		if _, err := c.session.Snapshot(); err != nil {
			c.invalidateSession()
			return err
		}
		return ctx.Err()
	}
	// OpenTunnel already fetched the policy before taking its SID snapshot.
	if c.core == nil && c.d.verifiedGateway() {
		if err := c.syncSPAPolicy(ctx, false); errors.Is(err, auth.ErrSessionInvalid) {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return c.restartSPAKnocks(ctx)
}

// Serialize the login resource request and SID snapshot with logout. Publish
// the core before setup so Close can still cancel node probes and prompts.
func (c *Client) prepareTunnel(ctx context.Context) (ref.SetupOptions, error) {
	c.sessionMu.Lock()
	defer c.sessionMu.Unlock()
	if c.closed || c.session == nil || c.login.SID == "" {
		return ref.SetupOptions{}, errors.New("not authenticated")
	}
	resource, err := c.session.ClientResource()
	if err != nil {
		return ref.SetupOptions{}, err
	}
	if c.d.SPAEnabled() && c.d.verifiedGateway() {
		spaErr := c.syncSPAPolicy(ctx, false)
		if errors.Is(spaErr, auth.ErrSessionInvalid) {
			return ref.SetupOptions{}, spaErr
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ref.SetupOptions{}, ctxErr
		}
	}
	// The resource or SPA policy response can rotate or revoke the SID before tunnel setup.
	snapshot, err := c.session.Snapshot()
	if err != nil {
		return ref.SetupOptions{}, err
	}
	c.saveCookies(ctx)
	data, err := json.Marshal(auth.ClientAuthData{DeviceID: c.device, Cookies: snapshot.Cookies})
	if err != nil {
		return ref.SetupOptions{}, err
	}
	var lookup func(context.Context, string) ([]netip.Addr, error)
	// SOCKS resolves the advertised hostname at the proxy. Never leak it to local DNS.
	if direct, ok := c.d.Dialer.(*net.Dialer); ok {
		resolver := direct.Resolver
		if resolver == nil {
			resolver = net.DefaultResolver
		}
		lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return resolver.LookupNetIP(ctx, "ip", host)
		}
	}
	c.core = ref.NewClient(ref.ClientOptions{
		LookupNodeIPs: lookup, TLSConfig: c.d.config, UnderlayDialer: c.d,
		Session: ref.SessionOptions{
			SID: snapshot.SID, SignKey: c.session.TunnelKey(),
			DeviceID: c.device, Username: c.login.Username,
		},
	})
	return ref.SetupOptions{ServerAddress: c.host, ServerPort: c.port, ClientData: data, ResourceData: resource,
		GatewayPins:             c.opts.Fingerprints,
		ConfirmNodeCertificates: c.ConfirmTunnelCertificates,
		OnL3ResourceMiss:        func() { diagnostic.Printf(ctx, "atrust.l3 packet=drop reason=no_resource") },
	}, nil
}

func (c *Client) OpenTunnel(ctx context.Context) (tunnel *protocol.Tunnel, err error) {
	defer func() {
		if err != nil {
			c.sessionMu.Lock()
			c.stopSPA()
			c.sessionMu.Unlock()
		}
	}()
	options, err := c.prepareTunnel(ctx)
	if err != nil {
		return nil, err
	}
	apps, entries, parseErr := parseApplications(options.ResourceData)
	diagnostic.Printf(ctx, "atrust.resources bytes=%d apps=%d parse=%s", len(options.ResourceData), len(apps), diagnostic.Result(parseErr))
	start := time.Now()
	_, err = c.core.SetupContext(ctx, options)
	diagnostic.Printf(ctx, "atrust.setup elapsed_ms=%d result=%s", time.Since(start).Milliseconds(), diagnostic.Result(err))
	if err != nil {
		return nil, err
	}
	c.sessionMu.Lock()
	defer c.sessionMu.Unlock()
	if c.closed {
		return nil, errors.New("not authenticated")
	}
	ip, err := c.core.IP()
	if err != nil {
		return nil, err
	}
	addr, ok := netip.AddrFromSlice(ip.To4())
	if !ok {
		return nil, errors.New("invalid aTrust virtual IPv4")
	}
	conn, err := c.core.NewL3Conn()
	diagnostic.Printf(ctx, "atrust.l3 result=%s", diagnostic.Result(err))
	if err != nil {
		return nil, err
	}
	if c.spaWeb != nil && c.d.verifiedGateway() {
		c.spaPlan.setWebApps(options.ResourceData, c.core.NodeGroups)
	}
	return &protocol.Tunnel{IP: addr, PacketConn: conn, StreamDial: c.streamDial(), ResourceInfo: entries}, nil
}

func (c *Client) Resources() (protocol.Resources, error) {
	var r protocol.Resources
	if c.core == nil {
		return r, errors.New("aTrust tunnel not initialized")
	}
	set, err := c.core.IPSet()
	if err != nil {
		return r, err
	}
	for _, p := range set.Prefixes() {
		v, err := netip.ParsePrefix(p.String())
		if err != nil {
			return r, err
		}
		if v.Addr().Is4() {
			r.Routes = append(r.Routes, v)
		}
	}
	// The parser already includes these IPv4 destinations in its IP set.
	mappings, _ := c.core.DNSResource()
	r.Hosts = staticHosts(mappings)
	for name := range r.Hosts {
		r.Domains = append(r.Domains, name)
	}
	slices.Sort(r.Domains)
	r.DNS, _ = c.AssignedDNS()
	return r, nil
}

// SOCKS receives only the DNS servers. Gateway host mappings are scoped
// to the selected service, while explicit user overrides apply to all ports.
func (c *Client) AssignedDNS() ([]netip.Addr, error) {
	if c.core == nil {
		return nil, errors.New("aTrust tunnel not initialized")
	}
	var dns []netip.Addr
	servers, _ := c.core.DNSServers()
	for _, s := range servers {
		a, err := netip.ParseAddr(s)
		if err == nil && a.Is4() {
			dns = append(dns, a)
		}
	}
	return dns, nil
}
func staticHosts(mappings map[string][]net.IP) map[string][]netip.Addr {
	var hosts map[string][]netip.Addr
	for name, ips := range mappings {
		host, err := protocol.NormalizeHost(name)
		if err != nil {
			continue
		}
		for _, ip := range ips {
			addr, ok := netip.AddrFromSlice(ip.To4())
			if !ok || !protocol.ValidHostIP(addr) || slices.Contains(hosts[host], addr) {
				continue
			}
			if hosts == nil {
				hosts = make(map[string][]netip.Addr)
			}
			hosts[host] = append(hosts[host], addr)
		}
	}
	return hosts
}

// The caller holds sessionMu. Discard both the tunnel credentials and any
// pending periodic work before another session event can run.
func (c *Client) invalidateSession() {
	if c.core != nil {
		c.core.InvalidateSession()
	}
	c.stopSPA()
}

func (c *Client) KeepAlive(ctx context.Context) error {
	c.sessionMu.Lock()
	defer c.sessionMu.Unlock()
	if c.closed || c.session == nil {
		return errors.New("not authenticated")
	}
	// Share the HTTP budget across the SID and optional policy requests.
	// UDP rounds and private line probes have their own deadlines.
	httpCtx, cancel := context.WithTimeout(ctx, c.opts.Timeout)
	defer cancel()
	r, err := c.session.Refresh(httpCtx)
	if err == nil {
		c.saveCookies(ctx)
		if c.core != nil {
			c.core.UpdateSession(r.SID, c.session.TunnelKey())
		}
		if c.spaPlan.timer != nil {
			err = c.refreshSPA(ctx, httpCtx)
		}
	}
	// An invalid SID during keepalive is recoverable. A denied login is not.
	if errors.Is(err, auth.ErrSessionInvalid) {
		c.invalidateSession()
		return protocol.ErrSessionExpired
	}
	if ctx.Err() != nil {
		c.stopSPA()
		return ctx.Err()
	}
	return err
}
func (c *Client) Close() {
	c.sessionMu.Lock()
	defer c.sessionMu.Unlock()
	if c.closed {
		return
	}
	c.closed = true
	c.stopSPA()
	if c.core != nil {
		c.core.Close()
	}
	if c.session != nil {
		if c.login.SID != "" && c.method != "portal" && c.method != "one_key" {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			if err := c.session.Logout(ctx); err != nil && !errors.Is(err, auth.ErrSessionInvalid) {
				log.Print("aTrust 未能确认 VPN 服务器注销")
			}
			c.saveCookies(c.diagCtx)
		}
		c.session.Close()
	}
}

// UnderlayEndpoints includes all advertised nodes because connections may be opened lazily.
func (c *Client) UnderlayEndpoints() []string {
	if c.core == nil {
		return nil
	}
	var result []string
	for _, target := range c.core.NodeTargets() {
		result = append(result, "https://"+target)
	}
	return result
}
