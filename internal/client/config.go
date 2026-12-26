package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"fmt"
	"gopkg.in/yaml.v3"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"uneasyconnect/internal/atrustref/client/atrust/auth"
	"uneasyconnect/internal/atrustspa"
	"uneasyconnect/internal/easyconnect"
	"uneasyconnect/internal/systemtun"
)

type SSHOptions struct {
	Host       string `yaml:"host"`
	ConfigFile string `yaml:"config_file,omitempty"`
	Executable string `yaml:"executable,omitempty"`
}

type Config struct {
	resourceSearch string

	domainPinned         bool
	spaAddress, spaCode  string
	certificateConfirmed bool // At most one certificate approval per manual connection.

	sources          Sources
	externalUsername bool
	externalPassword bool
	resolved         map[string]string
	totpCode         string

	ATrustCaptcha  string `json:"-" yaml:"-"`
	probeSummary   bool
	editorProbe    bool // The editor handles trust in the unsaved draft.
	passwordUI     PasswordUI
	captchaWeb     *captchaServer
	profilePath    string
	revision       [32]byte
	unified        *GatewaySettings
	unifiedID      string
	session        *session
	sshFirstHop    []netip.Addr
	SSH            SSHOptions
	Reconnect      bool
	Hosts          map[string][]netip.Addr
	ATrustMethod   string                      `json:"-" yaml:"-"`
	TopsecMethod   string                      `json:"-" yaml:"-"`
	ATrustDeviceID string                      `json:"atrust_device_id,omitempty" yaml:"atrust_device_id"`
	TopsecDeviceID string                      `json:"topsec_device_id,omitempty" yaml:"topsec_device_id"`
	CertLogin      bool                        `json:"-" yaml:"-"`
	EasyConnectHID *easyconnect.DeviceIdentity `json:"-" yaml:"-"`
	TOTPSecret     string                      `json:"totp_secret" yaml:"totp_secret"`
	ClientCert     string                      `json:"client_cert" yaml:"client_cert"`
	ClientKey      string                      `json:"client_key" yaml:"client_key"`
	Protocol       string                      `json:"protocol" yaml:"protocol"`
	ATrustDomain   string                      `json:"atrust_domain" yaml:"atrust_domain"`
	Server         string                      `json:"server" yaml:"server"`
	Mode           string                      `json:"mode" yaml:"mode"`
	Outbound       string                      `json:"outbound" yaml:"outbound"`
	Proxy          string                      `json:"proxy" yaml:"proxy"`
	Username       string                      `json:"username" yaml:"username"`
	Password       string                      `json:"password" yaml:"password"`
	fingerprints   easyconnect.Fingerprints
	tunnelPins     map[string]easyconnect.Fingerprints
	Insecure       bool   `json:"insecure" yaml:"insecure"`
	CA             string `json:"ca" yaml:"ca"`
	Listen         string `json:"listen" yaml:"listen"`
	Routes         string `json:"routes" yaml:"routes"`
	DNS            string `json:"dns" yaml:"dns"`
	DNSDomains     string `json:"dns_domains" yaml:"dns_domains"`
	Exclude        string `json:"exclude" yaml:"exclude"`
	Target         string `json:"target" yaml:"target"`
	TargetInsecure bool   `json:"target_insecure" yaml:"target_insecure"`
	Timeout        string `json:"timeout" yaml:"timeout"`
}

// Profile is the only accepted external schema. Config is the normalized
// runtime representation shared by the protocol implementations.
type Profile struct {
	VPN struct {
		Protocol    string              `yaml:"protocol"`
		Server      string              `yaml:"server"`
		Username    string              `yaml:"username"`
		Password    string              `yaml:"password"`
		TOTPSecret  string              `yaml:"totp_secret,omitempty"`
		TOTPCode    string              `yaml:"totp_code,omitempty"`
		Topsec      *TopsecOptions      `yaml:"topsec,omitempty"`
		ATrust      *ATrustOptions      `yaml:"atrust,omitempty"`
		EasyConnect *EasyConnectOptions `yaml:"easyconnect,omitempty"`
	} `yaml:"vpn"`
	Connection struct {
		Transport string     `yaml:"transport,omitempty"`
		SSH       SSHOptions `yaml:"ssh,omitempty"`
		Reconnect *bool      `yaml:"reconnect,omitempty"`
		Timeout   string     `yaml:"timeout"`
		UseProxy  bool       `yaml:"use_proxy"`
		ProxyURL  string     `yaml:"proxy_url"`
		TLS       struct {
			Fingerprint string `yaml:"fingerprint,omitempty"`
			Verify      *bool  `yaml:"verify,omitempty"`
			CA          string `yaml:"ca"`
		} `yaml:"tls"`
	} `yaml:"connection"`
	Network struct {
		Hosts       map[string]string `yaml:"hosts"`
		Mode        string            `yaml:"mode"`
		UnifiedID   string            `yaml:"unified_id,omitempty"`
		SocksListen string            `yaml:"socks_listen,omitempty"`
		Routes      struct {
			Mode    string   `yaml:"mode"`
			Include []string `yaml:"include"`
			Exclude []string `yaml:"exclude"`
		} `yaml:"tun_routes"`
		DNS struct {
			Mode    string   `yaml:"mode"`
			Servers []string `yaml:"servers"`
			Domains []string `yaml:"domains"`
		} `yaml:"dns"`
	} `yaml:"network"`
}

func loadConfig(path string) (Config, error) { return loadCommandConfig(path, "", "", false) }

func loadCommandConfig(path, diagnostic, target string, targetInsecure bool) (Config, error) {
	return loadRuntime(context.Background(), path, diagnostic, target, targetInsecure, nil)
}

func loadRuntime(ctx context.Context, path, diagnostic, target string, targetInsecure bool, confirm ConfirmSource) (Config, error) {
	var c Config
	if path == "" {
		return c, errors.New("-config is required; no default configuration file")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	c, err = runtimeConfig(ctx, b, path, diagnostic, target, targetInsecure, confirm)
	c.profilePath = path
	c.revision = sha256.Sum256(b)
	return c, err
}

func parseCommandConfig(b []byte, path, diagnostic, target string, targetInsecure bool) (Config, error) {
	return runtimeConfig(context.Background(), b, path, diagnostic, target, targetInsecure, nil)
}

func decodeProfile(b []byte) (Profile, Sources, error) {
	var raw Profile
	refs := Sources{}
	var doc yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader(b))
	if dec.Decode(&doc) != nil || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return raw, nil, errors.New("configuration must be a YAML mapping")
	}
	var extra yaml.Node
	if dec.Decode(&extra) != io.EOF {
		return raw, nil, errors.New("configuration must contain exactly one document")
	}
	if err := validateConfigNode(doc.Content[0]); err != nil {
		return raw, nil, err
	}
	if err := extractSources(doc.Content[0], "", refs); err != nil {
		return raw, nil, err
	}
	if len(refs) > 0 {
		var err error
		b, err = yaml.Marshal(&doc)
		if err != nil {
			return raw, nil, err
		}
	}
	dec = yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if dec.Decode(&raw) != nil {
		return raw, nil, errors.New("configuration contains unknown fields or invalid field types; use the nested YAML examples in configs/")
	}

	has := func(k, v string) bool { return v != "" || refs[k].present() }
	code := has("vpn.totp_code", raw.VPN.TOTPCode)
	secret := has("vpn.totp_secret", raw.VPN.TOTPSecret)
	legacy := raw.VPN.EasyConnect != nil && has("vpn.easyconnect.totp_secret", raw.VPN.EasyConnect.TOTPSecret)
	if code && (secret || legacy) || secret && legacy && (refs["vpn.totp_secret"].present() || refs["vpn.easyconnect.totp_secret"].present()) {
		return raw, nil, errors.New("TOTP 密钥与动态验证码只能配置一个来源")
	}
	return raw, refs, nil
}

func runtimeConfig(ctx context.Context, b []byte, path, diagnostic, target string, targetInsecure bool, confirm ConfirmSource) (Config, error) {
	raw, refs, err := decodeProfile(b)
	if err != nil {
		return Config{}, err
	}
	resolved := make(map[string]string)
	if err = refs.resolve(ctx, &raw, path, diagnostic, confirm, resolved); err != nil {
		return Config{}, err
	}
	if diagnostic == "probe" && refs.deferred() {
		raw.Network = Profile{}.Network
		raw.Network.Mode = "tun"
	}
	cfg, err := normalizeProfile(raw, refs, path, diagnostic, target, targetInsecure)
	if len(resolved) > 0 {
		if err != nil {
			return Config{}, errors.New("动态配置校验失败，请检查字段来源、返回类型和配置组合")
		}
		cfg.resolved = resolved
	}
	return cfg, err
}

func normalizeProfile(raw Profile, refs Sources, path, diagnostic, target string, targetInsecure bool) (Config, error) {
	c := Config{sources: refs, profilePath: path, totpCode: raw.VPN.TOTPCode}
	hasUser := raw.VPN.Username != "" || refs["vpn.username"].present()
	hasPassword := raw.VPN.Password != "" || refs["vpn.password"].present()
	c.Protocol = raw.VPN.Protocol
	c.Server = raw.VPN.Server
	c.Username = raw.VPN.Username
	c.Password = raw.VPN.Password
	if c.Protocol != "easyconnect" && c.Protocol != "atrust" && c.Protocol != "topsec" {
		return c, errors.New("vpn.protocol must be easyconnect, atrust or topsec")
	}
	c.TOTPSecret = strings.TrimSpace(raw.VPN.TOTPSecret)
	if c.TOTPSecret != "" {
		secret, err := parseTOTPSecret(c.TOTPSecret)
		if err != nil {
			return c, err
		}
		c.TOTPSecret = secret
	}
	if raw.VPN.Topsec != nil {
		if c.Protocol != "topsec" {
			return c, errors.New("vpn.topsec requires protocol topsec")
		}
		c.TopsecDeviceID = raw.VPN.Topsec.DeviceID
		t := raw.VPN.Topsec
		switch t.LoginMethod {
		case "", "password":
		case "sms", "cert", "twofactor", "qrcode", "oauth2", "qywechat", "dingtalk":
			c.TopsecMethod = t.LoginMethod
			if c.TOTPSecret != "" || c.otpProvider() != nil {
				return c, errors.New("TopSAP 仅账号密码登录支持 TOTP 配置")
			}
			if hasPassword && t.LoginMethod != "twofactor" || hasUser && t.LoginMethod != "twofactor" && t.LoginMethod != "sms" {
				return c, errors.New("请清空当前 TopSAP 登录方式不使用的用户名或密码")
			}
		default:
			return c, errors.New("vpn.topsec.login_method 仅支持 password、sms、cert、twofactor、qrcode、oauth2、qywechat 或 dingtalk")
		}
		if t.UsesCertificate() {
			if diagnostic != "probe" {
				c.ClientCert, c.ClientKey = t.Certificate.Cert, t.Certificate.Key
				if c.ClientCert == "" {
					return c, errors.New("请配置 vpn.topsec.client_certificate")
				}
			}
		} else if t.Certificate.Cert != "" || t.Certificate.Key != "" {
			return c, errors.New("vpn.topsec.client_certificate 需要选择 cert 或 twofactor 登录")
		}
		if c.TopsecDeviceID != "" {
			if _, err := validateDeviceID(c.TopsecDeviceID); err != nil {
				return c, errors.New("vpn.topsec.device_id 必须是 32 位十六进制字符串")
			}
		}
	}
	if raw.VPN.ATrust != nil {
		if c.Protocol != "atrust" {
			return c, errors.New("vpn.atrust requires protocol atrust")
		}
		if entries := raw.VPN.ATrust.TunnelFingerprints; len(entries) > 0 {
			c.tunnelPins = make(map[string]easyconnect.Fingerprints, len(entries))
			for addr, value := range entries {
				host, port, err := net.SplitHostPort(addr)
				number, e := strconv.ParseUint(port, 10, 16)
				if err != nil || host == "" || e != nil || number == 0 || strings.ContainsAny(host, " /\\\r\n\t") {
					return c, fmt.Errorf("无效的 aTrust 隧道地址 %q", addr)
				}
				pins, err := easyconnect.ParseFingerprints(value)
				if err != nil || len(pins) == 0 {
					return c, fmt.Errorf("请核对 aTrust 隧道 %s 的 SHA-256 指纹", addr)
				}
				c.tunnelPins[addr] = pins
			}
		}
		switch raw.VPN.ATrust.CaptchaType {
		case "", "auto", "text", "click":
			c.ATrustCaptcha = raw.VPN.ATrust.CaptchaType
		default:
			return c, errors.New("vpn.atrust.captcha_type must be auto, text or click")
		}
		switch raw.VPN.ATrust.LoginMethod {
		case "", "password":
		case "sms":
			c.ATrustMethod = "sms"
			if hasPassword {
				return c, errors.New("aTrust 手机号登录请留空 vpn.password")
			}
			if c.Username != "" {
				if _, err := auth.SMSPhone(c.Username); err != nil {
					return c, err
				}
			}
		case "one_key", "portal", "dingtalk", "govDingtalk", "feishu", "qywechat", "cas", "https_oauth2", "oauth2", "qrcode", "cert":
			c.ATrustMethod = raw.VPN.ATrust.LoginMethod
			if hasUser || hasPassword {
				return c, errors.New("该 aTrust 登录方式请留空 vpn.username 和 vpn.password")
			}
		default:
			return c, errors.New("vpn.atrust.login_method must be password, sms, cas, https_oauth2, oauth2, qrcode, cert, dingtalk, govDingtalk, feishu, qywechat, portal or one_key")
		}
		c.ClientCert, c.ClientKey = raw.VPN.ATrust.Certificate.Cert, raw.VPN.ATrust.Certificate.Key
		if diagnostic != "probe" && c.ATrustMethod == "cert" && c.ClientCert == "" {
			return c, errors.New("请配置 vpn.atrust.client_certificate")
		}
		c.ATrustDomain = raw.VPN.ATrust.AuthDomain
		if raw.VPN.ATrust.SPAEnabled {
			c.spaCode = strings.TrimSpace(raw.VPN.ATrust.SPACode)
		}
		if (c.ATrustMethod == "portal" || c.ATrustMethod == "one_key") && c.ATrustDomain != "" {
			return c, errors.New("官方会话交接沿用官方客户端的认证域，请清空 auth_domain")
		}
		c.ATrustDeviceID = raw.VPN.ATrust.DeviceID
		if c.ATrustDeviceID != "" {
			if _, err := validateDeviceID(c.ATrustDeviceID); err != nil {
				return c, errors.New("vpn.atrust.device_id 必须是 32 位十六进制字符串")
			}
		}
	}
	if raw.VPN.EasyConnect != nil {
		if c.Protocol != "easyconnect" {
			return c, errors.New("vpn.easyconnect requires protocol easyconnect")
		}
		if legacy := strings.TrimSpace(raw.VPN.EasyConnect.TOTPSecret); legacy != "" {
			secret, err := parseTOTPSecret(legacy)
			if err != nil {
				return c, err
			}
			if c.TOTPSecret != "" && c.TOTPSecret != secret {
				return c, errors.New("conflicting vpn.totp_secret and vpn.easyconnect.totp_secret")
			}
			c.TOTPSecret = secret
		}
		c.ClientCert = raw.VPN.EasyConnect.Certificate.Cert
		c.ClientKey = raw.VPN.EasyConnect.Certificate.Key
		switch raw.VPN.EasyConnect.LoginMethod {
		case "", "password":
		case "cert":
			c.CertLogin = true
			if hasUser || hasPassword {
				return c, errors.New("EasyConnect 证书登录请留空 vpn.username 和 vpn.password")
			}
			if diagnostic != "probe" && c.ClientCert == "" {
				return c, errors.New("请配置 vpn.easyconnect.client_certificate")
			}
		default:
			return c, errors.New("vpn.easyconnect.login_method must be password or cert")
		}
		if raw.VPN.EasyConnect.HID != nil {
			hid, err := easyconnect.ParseManualHID(raw.VPN.EasyConnect.HID.ID, raw.VPN.EasyConnect.HID.MAC, raw.VPN.EasyConnect.HID.HostName)
			if err != nil {
				return c, err
			}
			c.EasyConnectHID = hid
		}
	}
	u, e := url.Parse(c.Server)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return c, errors.New("vpn.server must be an HTTPS gateway URL")
	}
	if u.Port() != "" {
		port, e := strconv.Atoi(u.Port())
		if e != nil || port < 1 || port > 65535 {
			return c, errors.New("invalid gateway port")
		}
	}
	c.Reconnect = true
	if raw.Connection.Reconnect != nil {
		c.Reconnect = *raw.Connection.Reconnect
	}
	c.Timeout = raw.Connection.Timeout
	if c.Timeout == "" {
		c.Timeout = "15s"
	}
	if d, e := time.ParseDuration(c.Timeout); e != nil || d <= 0 {
		return c, errors.New("connection.timeout must be a positive duration")
	}
	c.Outbound = raw.Connection.Transport
	if c.Outbound == "" {
		c.Outbound = "direct"
		if raw.Connection.UseProxy {
			c.Outbound = "socks5"
		}
	}
	if c.Outbound != "socks5" && raw.Connection.UseProxy {
		return c, errors.New("use_proxy conflicts with connection.transport")
	}
	if c.Protocol == "atrust" && raw.VPN.ATrust != nil && raw.VPN.ATrust.SPAEnabled {
		if c.Outbound != "direct" {
			return c, errors.New("aTrust SPA 需要直连，SSH 和 SOCKS5 上游不支持 UDP")
		}
		c.spaAddress = atrustspa.GatewayAuthority(c.Server)
		if c.spaAddress == "" {
			return c, errors.New("SPA 需要有效的 HTTPS 网关地址")
		}
	}
	if c.Outbound == "ssh" {
		c.SSH = raw.Connection.SSH
		if !validSSHHost(c.SSH.Host) {
			return c, errors.New("connection.ssh.host must be an SSH alias or hostname")
		}
		if p := c.SSH.ConfigFile; p != "" && !filepath.IsAbs(p) && !strings.HasPrefix(p, "~/") {
			c.SSH.ConfigFile = filepath.Join(filepath.Dir(path), p)
		}
	} else if raw.Connection.SSH != (SSHOptions{}) {
		return c, errors.New("connection.ssh requires transport: ssh")
	}
	if c.Outbound != "direct" && c.Outbound != "ssh" && c.Outbound != "socks5" {
		return c, errors.New("connection.transport must be direct, socks5 or ssh")
	}
	if c.Outbound == "socks5" {
		c.Proxy = raw.Connection.ProxyURL
		if c.Proxy == "" {
			return c, errors.New("connection.proxy_url required for SOCKS5")
		}
	} else if raw.Connection.ProxyURL != "" {
		return c, errors.New("proxy_url must be empty unless using SOCKS5")
	}
	c.Insecure = raw.Connection.TLS.Verify != nil && !*raw.Connection.TLS.Verify
	c.CA = raw.Connection.TLS.CA
	if c.Insecure && raw.VPN.Topsec.RequiresVerification() {
		return c, errors.New("TopSAP 证书和第三方扫码登录需要开启网关证书验证")
	}
	pins, pinErr := easyconnect.ParseFingerprints(raw.Connection.TLS.Fingerprint)
	if pinErr != nil {
		return c, pinErr
	}
	if c.Insecure && c.CertLogin {
		return c, errors.New("EasyConnect 证书登录需要开启网关证书验证")
	}
	if len(pins) > 0 && c.Insecure {
		return c, errors.New("配置网关证书指纹时请关闭“忽略网关证书错误”（connection.tls.verify 必须为 true）")
	}
	c.fingerprints = pins
	switch raw.Network.Mode {
	case "web":
		if c.Protocol != "atrust" {
			return c, errors.New("network.mode web requires aTrust")
		}
		c.Mode = "web"
	case "tun":
		c.Mode = "connect"
	case "socks", "unified_socks":
		c.Mode = raw.Network.Mode
		if c.Mode == "unified_socks" {
			if c.Protocol == "topsec" || c.ATrustMethod != "" || c.CertLogin {
				return c, errors.New("统一 SOCKS5 网关仅支持 EasyConnect 或 aTrust 账号密码登录")
			}
			c.unifiedID = raw.Network.UnifiedID
			if c.unifiedID != strings.TrimSpace(c.unifiedID) {
				return c, errors.New("连接标识首尾不能有空白")
			}
		}
	default:
		return c, errors.New("network.mode must be tun, socks or unified_socks; diagnostics use debug subcommands")
	}
	c.Listen = raw.Network.SocksListen
	if err := c.applyNetworkRules(raw, diagnostic); err != nil {
		return c, &NetworkRuleError{err}
	}
	switch diagnostic {
	case "":
	case "resources":
		if c.Protocol != "easyconnect" && c.Protocol != "atrust" {
			return c, errors.New("debug resources 当前仅支持 EasyConnect 和 aTrust")
		}
		c.Mode = diagnostic
	case "apps":
		if c.Protocol != "atrust" {
			return c, errors.New("debug apps requires aTrust")
		}
		c.Mode = diagnostic
	case "probe", "login":
		c.Mode = diagnostic
	case "routes":
		c.Mode = "plan"
	case "check":
		c.Mode = "check"
		c.Target = target
		c.TargetInsecure = targetInsecure
	default:
		return c, errors.New("unknown debug command")
	}
	if c.Mode != "probe" && c.ATrustMethod == "sms" && !hasUser {
		return c, errors.New("请在 vpn.username 填写手机号")
	}
	if c.Mode != "probe" && c.TopsecMethod == "sms" && !hasUser {
		return c, errors.New("TopSAP 短信登录请在 vpn.username 填写用户名或手机号")
	}
	if c.Mode != "probe" && c.TopsecMethod == "twofactor" && !hasPassword {
		return c, errors.New("TopSAP 证书加密码登录需要 vpn.password")
	}
	if c.Mode != "probe" && c.TopsecMethod == "" && c.ATrustMethod == "" && !c.CertLogin && (!hasUser || !hasPassword) {
		return c, errors.New("vpn.username and vpn.password required")
	}
	if c.Mode == "socks" {
		host, port, e := net.SplitHostPort(c.Listen)
		ip, pe := netip.ParseAddr(host)
		n, ne := strconv.Atoi(port)
		if e != nil || pe != nil || !ip.IsLoopback() || ne != nil || n < 0 || n > 65535 {
			return c, errors.New("network.socks_listen requires a loopback IP and port")
		}
	}
	if c.Mode == "check" {
		u, e := url.Parse(c.Target)
		if e != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil {
			return c, errors.New("debug check requires -url with an HTTP(S) target")
		}
	}
	if c.isPKCS12() {
		if c.ClientKey != "" {
			return c, errors.New("P12/PFX 证书已包含私钥，请留空 client_certificate.key")
		}
	} else if (c.ClientCert == "") != (c.ClientKey == "") {
		return c, errors.New("client_certificate.cert and key must be supplied together")
	}
	for _, p := range []*string{&c.CA, &c.ClientCert, &c.ClientKey} {
		if *p != "" && !filepath.IsAbs(*p) {
			*p = filepath.Join(filepath.Dir(path), *p)
		}
	}
	return c, nil
}

// Reject aliases, nulls, duplicates and non-string list elements before decoding.
// Validation errors deliberately do not echo values that may contain credentials.
// NetworkRuleError directs the desktop editor to the routing or DNS pane.
type NetworkRuleError struct{ error }

func (c *Config) applyNetworkRules(raw Profile, diagnostic string) error {
	// Keep inactive editor values in the profile, never in the running configuration.
	if raw.Network.Mode == "tun" || diagnostic == "routes" {
		r := raw.Network.Routes
		switch r.Mode {
		case "", "auto":
			c.Routes = "auto"
		case "global":
			c.Routes = "0.0.0.0/0"
		case "manual":
			if len(r.Include) == 0 {
				return errors.New("自定义路由至少需要一个包含网段，例如 10.0.0.0/8")
			}
			for _, v := range r.Include {
				p, e := netip.ParsePrefix(v)
				if e != nil || !p.Addr().Is4() {
					return fmt.Errorf("包含网段「%s」格式错误，请填写 IPv4 网段，例如 10.0.0.0/8", v)
				}
			}
			c.Routes = strings.Join(r.Include, ",")
		default:
			return errors.New("tun_routes.mode must be auto, global or manual")
		}
		for _, v := range r.Exclude {
			if _, err := parseExclusion(v); err != nil {
				return fmt.Errorf("排除地址「%s」格式错误，请填写 IPv4 地址或网段", v)
			}
		}
		c.Exclude = strings.Join(r.Exclude, ",")
	}
	if raw.Network.Mode == "web" && diagnostic != "routes" && diagnostic != "check" {
		raw.Network.DNS.Mode = "disabled"
		raw.Network.Hosts = nil
	}
	dnsMode := raw.Network.DNS.Mode
	if dnsMode == "" {
		dnsMode = "disabled"
	}
	switch dnsMode {
	case "auto":
		c.DNS = "auto"
	case "disabled":
		raw.Network.DNS.Domains = nil
	case "manual":
		if len(raw.Network.DNS.Servers) == 0 {
			return errors.New("手动 DNS 至少需要一个服务器地址")
		}
		for _, s := range raw.Network.DNS.Servers {
			ip, e := netip.ParseAddr(s)
			if e != nil || !ip.Is4() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLoopback() || (c.Mode == "connect" && systemtun.IsReserved(ip)) {
				return fmt.Errorf("DNS 服务器「%s」不可用，请填写有效的单播 IPv4 地址", s)
			}
		}
		c.DNS = strings.Join(raw.Network.DNS.Servers, ",")
	default:
		return errors.New("dns.mode must be auto, manual or disabled")
	}
	if raw.Network.Mode != "tun" && diagnostic != "routes" {
		raw.Network.DNS.Domains = nil
	}
	for _, domain := range raw.Network.DNS.Domains {
		if len(domain) == 0 || len(domain) > 253 {
			return fmt.Errorf("分域后缀「%s」格式错误，例如 corp.example", domain)
		}
		for _, label := range strings.Split(strings.TrimSuffix(domain, "."), ".") {
			if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return fmt.Errorf("分域后缀「%s」格式错误，例如 corp.example", domain)
			}
			for _, r := range label {
				if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
					return fmt.Errorf("分域后缀「%s」格式错误，例如 corp.example", domain)
				}
			}
		}
	}
	c.Hosts = make(map[string][]netip.Addr)
	for name, value := range raw.Network.Hosts {
		host, err := easyconnect.NormalizeHost(name)
		ip, ipErr := netip.ParseAddr(value)
		if err != nil || ipErr != nil || !easyconnect.ValidHostIP(ip) {
			return errors.New("network.hosts requires exact hostnames mapped to unicast IPv4 addresses")
		}
		if _, exists := c.Hosts[host]; exists {
			return errors.New("network.hosts contains duplicate normalized hostnames")
		}
		c.Hosts[host] = []netip.Addr{ip}
	}
	c.DNSDomains = strings.Join(raw.Network.DNS.Domains, ",")
	return nil
}

func validateConfigNode(n *yaml.Node) error {
	return validateConfigNodeValues(n, false)
}

func validateConfigNodeValues(n *yaml.Node, hostValues bool) error {
	switch n.Kind {
	case yaml.MappingNode:
		seen := map[string]bool{}
		for i := 0; i < len(n.Content); i += 2 {
			k := n.Content[i]
			if k.Kind != yaml.ScalarNode || k.Tag != "!!str" || seen[k.Value] {
				return errors.New("configuration has duplicate or invalid keys")
			}
			seen[k.Value] = true
			v := n.Content[i+1]
			if v.Kind == yaml.ScalarNode {
				want := "!!str"
				if !hostValues && (k.Value == "verify" || k.Value == "use_proxy" || k.Value == "reconnect" || k.Value == "spa_enabled") {
					want = "!!bool"
				}
				if v.Tag != want {
					return errors.New("configuration scalar has an invalid type")
				}
			}

			if err := validateConfigNodeValues(n.Content[i+1], k.Value == "hosts"); err != nil {
				return err
			}
		}
	case yaml.SequenceNode:
		for _, v := range n.Content {
			if v.Kind != yaml.ScalarNode || v.Tag != "!!str" {
				return errors.New("configuration lists must contain strings")
			}
		}
	case yaml.ScalarNode:
		if n.Tag != "!!str" && n.Tag != "!!bool" {
			return errors.New("configuration values must have explicit string or boolean types; null is not allowed")
		}
	default:
		return errors.New("configuration aliases are not supported")
	}
	return nil
}

// Accept only the parameters supported by both protocol clients. Never echo a URI.
func parseTOTPSecret(input string) (string, error) {
	if strings.HasPrefix(strings.ToLower(input), "otpauth:") {
		invalid := errors.New("vpn.totp_secret 需要 otpauth://totp/ 链接，且只能包含一个有效的 secret")
		u, err := url.Parse(input)
		if err != nil || !strings.EqualFold(u.Host, "totp") || u.User != nil || strings.Trim(u.Path, "/ ") == "" || u.Fragment != "" {
			return "", invalid
		}
		params, err := url.ParseQuery(u.RawQuery)
		if err != nil || len(params["secret"]) != 1 {
			return "", invalid
		}
		for key, values := range params {
			if len(values) != 1 {
				return "", invalid
			}
			switch key {
			case "secret", "issuer":
			case "algorithm", "digits", "period":
				expected := map[string]string{"algorithm": "SHA1", "digits": "6", "period": "30"}[key]
				if !strings.EqualFold(values[0], expected) {
					return "", errors.New("TOTP 链接仅支持 SHA1、6 位、30 秒周期")
				}
			default:
				return "", errors.New("TOTP 链接包含不支持的参数")
			}
		}
		input = params.Get("secret")
	}
	secret := strings.ToUpper(input)
	encoding := base32.StdEncoding
	if !strings.Contains(secret, "=") {
		encoding = encoding.WithPadding(base32.NoPadding)
	}
	decoded, err := encoding.DecodeString(secret)
	if err != nil || len(decoded) == 0 || encoding.EncodeToString(decoded) != secret {
		return "", errors.New("vpn.totp_secret 必须是有效的 Base32 密钥或 otpauth://totp/ 链接")
	}
	return secret, nil
}

type TopsecOptions struct {
	DeviceID    string `yaml:"device_id"`
	LoginMethod string `yaml:"login_method,omitempty"`
	Certificate struct {
		Cert string `yaml:"cert"`
		Key  string `yaml:"key,omitempty"`
	} `yaml:"client_certificate,omitempty"`
}

func (o *TopsecOptions) UsesCertificate() bool {
	return o != nil && (o.LoginMethod == "cert" || o.LoginMethod == "twofactor")
}

func (o *TopsecOptions) RequiresVerification() bool {
	return o.UsesCertificate() || o != nil && (o.LoginMethod == "qywechat" || o.LoginMethod == "dingtalk")
}

func (o *TopsecOptions) PasswordLogin() bool {
	return o == nil || o.LoginMethod == "" || o.LoginMethod == "password"
}

type ATrustOptions struct {
	SPAEnabled         bool              `yaml:"spa_enabled,omitempty"`
	SPACode            string            `yaml:"spa_code,omitempty"`
	TunnelFingerprints map[string]string `yaml:"tunnel_fingerprints,omitempty"`
	CaptchaType        string            `yaml:"captcha_type,omitempty"`
	Certificate        struct {
		Cert string `yaml:"cert"`
		Key  string `yaml:"key"`
	} `yaml:"client_certificate,omitempty"`
	LoginMethod string `yaml:"login_method,omitempty"`
	DeviceID    string `yaml:"device_id,omitempty"`
	AuthDomain  string `yaml:"auth_domain"`
}

func (o *ATrustOptions) ScanLogin() bool {
	return o != nil && auth.IsScan("auth/"+o.LoginMethod)
}

func (o *ATrustOptions) BrowserLogin() bool {
	return o != nil && (o.LoginMethod == "one_key" || o.LoginMethod == "portal" || o.ScanLogin() || o.LoginMethod == "oauth2" || o.LoginMethod == "cas" || o.LoginMethod == "https_oauth2")
}

type EasyConnectHIDOptions struct {
	ID       string `yaml:"id,omitempty"`
	MAC      string `yaml:"mac,omitempty"`
	HostName string `yaml:"hostname,omitempty"`
}

type EasyConnectOptions struct {
	LoginMethod string `yaml:"login_method,omitempty"`
	TOTPSecret  string `yaml:"totp_secret,omitempty"` // Legacy EasyConnect profiles.
	Certificate struct {
		Cert string `yaml:"cert"`
		Key  string `yaml:"key"`
	} `yaml:"client_certificate"`
	HID *EasyConnectHIDOptions `yaml:"hid,omitempty"`
}
