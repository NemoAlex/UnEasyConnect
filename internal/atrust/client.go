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
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	ref "uneasyconnect/internal/atrustref/client/atrust"
	"uneasyconnect/internal/atrustref/client/atrust/auth"
	"uneasyconnect/internal/atrustref/client/authchallenge"
	"uneasyconnect/internal/diagnostic"
	"uneasyconnect/internal/easyconnect"
)

type transport struct {
	easyconnect.Dialer
	config *tls.Config
}

func (d *transport) ExcludeIP(net.IP)       {}
func (d *transport) TLSConfig() *tls.Config { return d.config }

type Client struct {
	captchaType    string
	PasswordChange *auth.PasswordChange
	webApps        []Application
	sessionMu      sync.Mutex
	closed         bool
	opts           easyconnect.Options
	method         string
	domain         string
	host           string
	port           int
	d              *transport
	session        *auth.Session
	core           *ref.Client
	device         string
	login          auth.LoginResult
}

func New(o easyconnect.Options, domain, device string) (*Client, error) {
	validator, err := easyconnect.New(o)
	if err != nil {
		return nil, err
	}
	validator.Close()
	u, _ := url.Parse(o.Server)
	port := 443
	if u.Port() != "" {
		port, _ = strconv.Atoi(u.Port())
	}
	return &Client{opts: o, device: device, domain: domain, host: u.Hostname(), port: port, d: &transport{Dialer: o.Dialer, config: o.GatewayTLSConfig()}}, nil
}
func (c *Client) newSession(ctx context.Context) *auth.Session {
	s := auth.NewSessionContext(ctx, net.JoinHostPort(c.host, strconv.Itoa(c.port)), nil, c.d.DialContext)
	s.ConfigureTLS(c.d.config)
	return s
}
func (c *Client) Probe(ctx context.Context) ([]auth.AuthInfo, error) {
	s := c.newSession(ctx)
	defer s.Close()
	return s.GetAuthInfoList()
}
func (c *Client) challenges(ctx context.Context) authchallenge.Handler {
	return authchallenge.HandlerFuncs{
		ExternalLogin: func(ch authchallenge.ExternalLoginChallenge) (authchallenge.ExternalLoginResponse, error) {
			if c.opts.NonInteractive || c.opts.ChallengeHandler == nil {
				return authchallenge.ExternalLoginResponse{}, errors.New("aTrust 浏览器登录需要手动连接")
			}
			value, err := c.opts.ChallengeHandler(ctx, easyconnect.Challenge{Kind: string(ch.Kind), LoginURL: ch.LoginURL})
			return authchallenge.ExternalLoginResponse{CallbackURL: strings.TrimSpace(value)}, err
		},
		TextCaptcha: func(ch authchallenge.TextCaptchaChallenge) (authchallenge.TextCaptchaResponse, error) {
			if c.opts.NonInteractive || c.opts.ChallengeHandler == nil {
				return authchallenge.TextCaptchaResponse{}, errors.New("aTrust 需要字符验证码，请手动连接")
			}
			code, err := c.opts.ChallengeHandler(ctx, easyconnect.Challenge{Kind: "captcha", Image: ch.Image, CanSwitchCaptcha: true})
			return authchallenge.TextCaptchaResponse{Code: code}, err
		},
		ClickCaptcha: func(ch authchallenge.ClickCaptchaChallenge) (authchallenge.ClickCaptchaResponse, error) {
			return c.clickCaptcha(ctx, ch.Image)
		},
		Code: func(ch authchallenge.CodeChallenge) (authchallenge.CodeResponse, error) {
			switch ch.Kind {
			case "alert", "test-device", "qrcode", authchallenge.CodeCustomToken, authchallenge.CodeBindTOTP, authchallenge.CodeSecondary, authchallenge.CodeTOTP, authchallenge.CodeSMS, authchallenge.CodeRadius, authchallenge.CodeDevice:
			default:
				return authchallenge.UnsupportedHandler{}.HandleCodeChallenge(ch)
			}
			if c.opts.ChallengeHandler == nil || c.opts.NonInteractive {
				return authchallenge.UnsupportedHandler{}.HandleCodeChallenge(ch)
			}
			if err := ctx.Err(); err != nil {
				return authchallenge.CodeResponse{}, err
			}
			prompt := easyconnect.Challenge{Message: ch.Message, CanRebindTOTP: ch.CanRebindTOTP, Image: ch.Image, Recipient: ch.Recipient, Kind: string(ch.Kind), Required: ch.Required}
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
		return "CAS（手动回调）"
	case "auth/httpsOauth2":
		return "自定义 HTTPS OAuth2（手动回调）"
	default:
		return displayLabel(kind) + "（未接入）"
	}
}

func (c *Client) chooseDomain(ctx context.Context, infos []auth.AuthInfo) (string, error) {
	kind := AuthType(c.method)
	var domains, labels []string
	seen := map[string]bool{}
	var entryErr error
	for _, item := range infos {
		if item.AuthType != kind || seen[item.LoginDomain] {
			continue
		}
		if err := item.ExternalLoginError(); err != nil {
			entryErr = err
			continue
		}
		seen[item.LoginDomain] = true
		domains = append(domains, item.LoginDomain)
		label := item.LoginDomain
		if item.AuthName != "" && item.AuthName != label {
			label = item.AuthName + " (" + label + ")"
		}
		labels = append(labels, displayLabel(label))
	}
	switch len(domains) {
	case 0:
		if entryErr != nil {
			return "", entryErr
		}
		var methods []string
		for _, info := range infos {
			name := LoginMethodName(info.AuthType)
			if !slices.Contains(methods, name) {
				methods = append(methods, name)
			}
		}
		if len(methods) == 0 {
			return "", errors.New("aTrust 网关未返回登录方式")
		}
		return "", errors.New("aTrust 网关未提供" + LoginMethodName(kind) + "登录，可用方式：" + strings.Join(methods, "、"))
	case 1:
		return domains[0], nil
	}
	if c.opts.NonInteractive || c.opts.ChallengeHandler == nil {
		return "", errors.New("多个认证域，请配置 vpn.atrust.auth_domain")
	}
	answer, err := c.opts.ChallengeHandler(ctx, easyconnect.Challenge{Kind: "domain", Choices: labels, Required: 1})
	if err != nil {
		return "", err
	}
	index, err := strconv.Atoi(strings.TrimSpace(answer))
	if err != nil || index < 1 || index > len(domains) {
		return "", errors.New("认证域选择无效")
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
	c.session = c.newSession(ctx)
	domain := c.domain
	if domain == "" && c.method != "one_key" && c.method != "portal" {
		infos, err := c.session.GetAuthInfoList()
		if err != nil {
			return err
		}
		domain, err = c.chooseDomain(ctx, infos)
		if err != nil {
			return err
		}
	}
	b, err := hex.DecodeString(c.device)
	if err != nil || len(b) != 16 {
		return errors.New("invalid aTrust device ID")
	}
	method, err := auth.NewLoginMethod(auth.LoginMethodOptions{AuthType: AuthType(c.method), Username: user, Password: password, Phone: user, Domain: domain})
	if err != nil {
		return err
	}
	result, err := c.session.Login(method, auth.LoginOptions{
		CaptchaType:    c.captchaType,
		PasswordChange: c.PasswordChange, Certificate: c.opts.Certificate,
		DeviceID:         c.device,
		MACAddresses:     []string{net.HardwareAddr{2, b[0], b[1], b[2], b[3], b[4]}.String()},
		TOTPSecret:       c.opts.TOTPSecret,
		NonInteractive:   c.opts.NonInteractive || c.opts.ChallengeHandler == nil,
		ChallengeHandler: c.challenges(ctx),
	})
	if err != nil {
		return err
	}
	c.domain = domain
	c.login = result
	return nil
}

func (c *Client) LoginDomain() string { return c.domain }

func (c *Client) OpenTunnel(ctx context.Context) (*easyconnect.Tunnel, error) {
	if c.session == nil || c.login.SID == "" {
		return nil, errors.New("not authenticated")
	}
	resource, err := c.session.ClientResource()
	if err != nil {
		return nil, err
	}
	apps, parseErr := parseApplications(resource)
	diagnostic.Printf(ctx, "atrust.resources bytes=%d apps=%d parse=%s", len(resource), len(apps), diagnostic.Result(parseErr))
	for _, app := range apps {
		if app.Address != "" {
			c.webApps = append(c.webApps, app)
		}
	}
	// The resource response can rotate or revoke the SID before tunnel setup.
	snapshot, err := c.session.Snapshot()
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(auth.ClientAuthData{DeviceID: c.device, Cookies: snapshot.Cookies})
	if err != nil {
		return nil, err
	}
	c.core = ref.NewClient(ref.ClientOptions{TLSConfig: c.d.config, UnderlayDialer: c.d, Session: ref.SessionOptions{SID: snapshot.SID, DeviceID: c.device, Username: c.login.Username}})
	start := time.Now()
	_, err = c.core.SetupContext(ctx, ref.SetupOptions{ServerAddress: c.host, ServerPort: c.port, ClientData: data, ResourceData: resource})
	diagnostic.Printf(ctx, "atrust.setup elapsed_ms=%d result=%s", time.Since(start).Milliseconds(), diagnostic.Result(err))
	if err != nil {
		return nil, err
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
	tunnel := &easyconnect.Tunnel{IP: addr, PacketConn: conn, StreamDial: c.dialStream}
	return tunnel, nil
}
func (c *Client) Resources() (easyconnect.Resources, error) {
	var r easyconnect.Resources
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
	servers, _ := c.core.DNSServers()
	for _, s := range servers {
		a, err := netip.ParseAddr(s)
		if err == nil && a.Is4() {
			r.DNS = append(r.DNS, a)
		}
	}
	return r, nil
}
func staticHosts(mappings map[string][]net.IP) map[string][]netip.Addr {
	var hosts map[string][]netip.Addr
	for name, ips := range mappings {
		host, err := easyconnect.NormalizeHost(name)
		if err != nil {
			continue
		}
		for _, ip := range ips {
			addr, ok := netip.AddrFromSlice(ip.To4())
			if !ok || !easyconnect.ValidHostIP(addr) || slices.Contains(hosts[host], addr) {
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

func (c *Client) KeepAlive(ctx context.Context) error {
	c.sessionMu.Lock()
	defer c.sessionMu.Unlock()
	if c.closed || c.session == nil {
		return errors.New("not authenticated")
	}
	ctx, cancel := context.WithTimeout(ctx, c.opts.Timeout)
	defer cancel()
	r, err := c.session.Refresh(ctx)
	// An invalid SID during keepalive is recoverable. A denied login is not.
	if errors.Is(err, auth.ErrSessionInvalid) {
		return easyconnect.ErrSessionExpired
	}
	if err != nil {
		return err
	}
	if c.core != nil {
		c.core.UpdateSID(r.SID)
	}
	return nil
}
func (c *Client) Close() {
	c.sessionMu.Lock()
	defer c.sessionMu.Unlock()
	if c.closed {
		return
	}
	c.closed = true
	if c.core != nil {
		c.core.Close()
	}
	if c.session != nil {
		if c.login.SID != "" && c.method != "portal" && c.method != "one_key" {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			if err := c.session.Logout(ctx); err != nil && !errors.Is(err, auth.ErrSessionInvalid) {
				log.Print("aTrust 未能确认网关注销")
			}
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
	for _, g := range c.core.NodeGroups {
		for _, node := range append(append([]string{}, g.WAN...), g.LAN...) {
			result = append(result, "https://"+node)
		}
	}
	return result
}
