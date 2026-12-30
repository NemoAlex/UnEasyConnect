package client

import (
	"context"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"uneasyconnect/internal/atrustspa"
	"uneasyconnect/internal/config"
	"uneasyconnect/internal/easyconnect"
	"uneasyconnect/internal/protocol"
	"uneasyconnect/internal/sshtransport"
)

type SSHOptions = config.SSHOptions
type TopsecOptions = config.TopsecOptions
type ATrustOptions = config.ATrustOptions
type EasyConnectOptions = config.EasyConnectOptions
type EasyConnectHIDOptions = config.EasyConnectHIDOptions
type Profile config.Profile

func (p Profile) LoginMethod() string { return config.Profile(p).LoginMethod() }

// connectionState survives reconnects. Login and trust callbacks update this
// one instance regardless of the outbound transport used by an attempt.
type connectionState struct {
	domainPinned         bool
	certificateConfirmed bool // At most one certificate approval per manual connection.
	externalUsername     bool
	externalPassword     bool
	passwordUI           PasswordUI
	revision             [32]byte
	unified              *GatewaySettings
	session              *session
	ATrustDeviceID       string `json:"atrust_device_id,omitempty" yaml:"atrust_device_id"`
	TopsecDeviceID       string `json:"topsec_device_id,omitempty" yaml:"topsec_device_id"`
	ATrustDomain         string `json:"atrust_domain" yaml:"atrust_domain"`
	Username             string `json:"username" yaml:"username"`
	Password             string `json:"password" yaml:"password"`
	fingerprints         protocol.Fingerprints
	tunnelPins           map[string]protocol.Fingerprints
	Listen               string `json:"listen" yaml:"listen"`
}

// Config combines normalized connection parameters with per-connection
// state. The YAML schema lives in config.Profile.
type Config struct {
	connectionState
	challengeState

	resourceSearch      string
	spaAddress, spaCode string
	sources             Sources
	resolved            map[string]string
	totpCode            string

	ATrustCaptcha  string `json:"-" yaml:"-"`
	probeSummary   bool
	editorProbe    bool // The editor handles trust in the unsaved draft.
	profilePath    string
	unifiedID      string
	SSH            SSHOptions `json:"-" yaml:"-"`
	sshRules       sshRules
	sshTrusted     map[string]string
	Reconnect      bool
	Hosts          map[string][]netip.Addr
	ATrustMethod   string                      `json:"-" yaml:"-"`
	TopsecMethod   string                      `json:"-" yaml:"-"`
	CertLogin      bool                        `json:"-" yaml:"-"`
	EasyConnectHID *easyconnect.DeviceIdentity `json:"-" yaml:"-"`
	TOTPSecret     string                      `json:"totp_secret" yaml:"totp_secret"`
	ClientCert     string                      `json:"client_cert" yaml:"client_cert"`
	ClientKey      string                      `json:"client_key" yaml:"client_key"`
	Protocol       string                      `json:"protocol" yaml:"protocol"`
	Server         string                      `json:"server" yaml:"server"`
	Mode           string                      `json:"mode" yaml:"mode"`
	Outbound       string                      `json:"outbound" yaml:"outbound"`
	Proxy          string                      `json:"proxy" yaml:"proxy"`
	Insecure       bool                        `json:"insecure" yaml:"insecure"`
	CA             string                      `json:"ca" yaml:"ca"`
	Routes         string                      `json:"routes" yaml:"routes"`
	DNS            string                      `json:"dns" yaml:"dns"`
	DNSDomains     string                      `json:"dns_domains" yaml:"dns_domains"`
	Exclude        string                      `json:"exclude" yaml:"exclude"`
	Target         string                      `json:"target" yaml:"target"`
	TargetInsecure bool                        `json:"target_insecure" yaml:"target_insecure"`
	Timeout        string                      `json:"timeout" yaml:"timeout"`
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
	b, err := readProfile(path)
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
	raw, refs, err := config.Decode(b)
	return Profile(raw), Sources(refs), err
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
	// Runtime diagnostics and profile writebacks use the same selection.
	// Only the validation copy changes. Never read an inactive source here.
	if diagnostic != "" && refs.deferred() {
		// Diagnostics select their own access path, without resolving the
		// saved listener, mode, or network settings that they do not use.
		switch diagnostic {
		case "check":
			raw.Network.Mode = "socks"
		case "routes":
			raw.Network.Mode = "tun"
		default:
			raw.Network = Profile{}.Network
			raw.Network.Mode = "tun"
		}
	}
	c, err := validateProfile(raw, refs, path, diagnostic, nil)
	if err != nil {
		return c, err
	}
	switch diagnostic {
	case "":
	case "apps":
		if c.Protocol != "atrust" {
			return c, errors.New("debug apps requires aTrust")
		}
		c.Mode = diagnostic
	case "probe", "login", "resources":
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
	if c.Mode == "check" {
		u, e := url.Parse(c.Target)
		if e != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil {
			return c, errors.New("debug check requires -url with an HTTP(S) target")
		}
	}
	return c, nil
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

func (c *Config) validateGateway() error {
	u, e := url.Parse(c.Server)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("vpn.server must be an HTTPS VPN server URL")
	}
	if u.Port() != "" {
		port, e := strconv.Atoi(u.Port())
		if e != nil || port < 1 || port > 65535 {
			return errors.New("invalid VPN server port")
		}
	}
	return nil
}

func (c *Config) applyTiming(raw Profile) error {
	c.Reconnect = true
	if raw.Connection.Reconnect != nil {
		c.Reconnect = *raw.Connection.Reconnect
	}
	c.Timeout = raw.Connection.Timeout
	if c.Timeout == "" {
		c.Timeout = "15s"
	}
	if d, e := time.ParseDuration(c.Timeout); e != nil || d <= 0 {
		return errors.New("connection.timeout must be a positive duration")
	}
	return nil
}

func (c *profileValidator) applyOutbound(raw Profile, path string) error {
	// An explicit transport can be validated independently of all its options.
	if !c.known("connection.transport") || raw.Connection.Transport == "" && !c.known("connection.use_proxy") {
		return nil
	}
	c.Outbound = raw.Connection.Transport
	if c.Outbound == "" {
		c.Outbound = "direct"
		if raw.Connection.UseProxy {
			c.Outbound = "socks5"
		}
	}
	if c.Outbound != "socks5" && raw.Connection.UseProxy {
		return errors.New("use_proxy conflicts with connection.transport")
	}
	if c.Protocol == "atrust" && raw.VPN.ATrust != nil && raw.VPN.ATrust.SPAEnabled {
		if c.Outbound != "direct" {
			return errors.New("aTrust SPA 需要直连，SSH 和 SOCKS5 上游不支持 UDP")
		}
		if c.known("vpn.server") {
			c.spaAddress = atrustspa.GatewayAuthority(c.Server)
			if c.spaAddress == "" {
				return errors.New("SPA 需要有效的 VPN 服务器地址（HTTPS）")
			}
		}
	}
	if c.Protocol == "ssh" {
		if c.Outbound != "direct" || raw.Connection.ProxyURL != "" {
			return errors.New("独立 SSH 隧道不支持再设置上游代理，请通过 ProxyJump 跳转")
		}
		if raw.Connection.SSH.Host != "" || raw.Connection.SSH.Username != "" || raw.Connection.SSH.Password != "" {
			return errors.New("独立 SSH 请使用 vpn.server、vpn.username 和 vpn.password")
		}
		if c.TOTPSecret != "" || c.totpCode != "" || c.otpProvider() != nil {
			return errors.New("SSH 不支持 TOTP")
		}
		c.Outbound = "ssh"
	}
	if c.Outbound == "ssh" {
		c.SSH = raw.Connection.SSH
		if c.Protocol == "ssh" {
			c.SSH.Host = c.Server
		}
		if c.SSH.Port != "" {
			n, e := strconv.ParseUint(c.SSH.Port, 10, 16)
			if e != nil || n == 0 {
				return errors.New("SSH 端口须为 1 至 65535")
			}
		}
		hostKey := "connection.ssh.host"
		if c.Protocol == "ssh" {
			hostKey = "vpn.server"
		}
		if c.known(hostKey) && !sshtransport.ValidHost(c.SSH.Host) {
			return errors.New("请填写 SSH 主机名、IP 或 SSH Config 别名，端口单独填写")
		}
		for _, p := range []*string{&c.SSH.ConfigFile, &c.SSH.IdentityFile, &c.SSH.KnownHostsFile} {
			if *p != "" && !filepath.IsAbs(*p) && !strings.HasPrefix(*p, "~/") {
				*p = filepath.Join(filepath.Dir(path), *p)
			}
		}
	} else if c.known("vpn.protocol") && raw.Connection.SSH != (SSHOptions{}) {
		return errors.New("connection.ssh requires transport: ssh")
	}
	if c.Outbound != "direct" && c.Outbound != "ssh" && c.Outbound != "socks5" {
		return errors.New("connection.transport must be direct, socks5 or ssh")
	}
	if c.Outbound == "socks5" {
		c.Proxy = raw.Connection.ProxyURL
		if c.Proxy == "" && c.known("connection.proxy_url") {
			return errors.New("connection.proxy_url required for SOCKS5")
		}
	} else if raw.Connection.ProxyURL != "" {
		return errors.New("proxy_url must be empty unless using SOCKS5")
	}
	return nil
}

func (c *profileValidator) applyTLS(raw Profile) error {
	c.Insecure = c.known("connection.tls.verify") && raw.Connection.TLS.Verify != nil && !*raw.Connection.TLS.Verify
	c.CA = raw.Connection.TLS.CA
	if c.Insecure && raw.VPN.Topsec.RequiresVerification() {
		return errors.New("TopSAP 证书和第三方扫码登录需要开启 VPN 服务器证书验证")
	}
	pins, pinErr := protocol.ParseFingerprints(raw.Connection.TLS.Fingerprint)
	if pinErr != nil {
		return pinErr
	}
	if c.Insecure && c.CertLogin {
		return errors.New("EasyConnect 证书登录需要开启 VPN 服务器证书验证")
	}
	if len(pins) > 0 && c.Insecure {
		return errors.New("配置 VPN 服务器证书指纹时请关闭“忽略 VPN 服务器证书错误”（connection.tls.verify 必须为 true）")
	}
	c.fingerprints = pins
	return nil
}

func (c *profileValidator) applyMode(raw Profile) error {
	switch raw.Network.Mode {
	case "web":
		if c.known("vpn.protocol") && c.Protocol != "atrust" {
			return errors.New("network.mode web requires aTrust")
		}
		c.Mode = "web"
	case "tun":
		c.Mode = "connect"
	case "socks", "unified_socks":
		c.Mode = raw.Network.Mode
		if c.Mode == "unified_socks" && c.known("vpn.protocol") && !config.SupportsUnified(c.Protocol, raw.LoginMethod()) {
			return errors.New(config.UnifiedRequirement)
		}
	default:
		return errors.New("network.mode must be tun, unified_socks, socks or web; diagnostics use debug subcommands")
	}
	if c.Mode == "connect" || c.Mode == "unified_socks" {
		c.unifiedID = raw.Network.UnifiedID
		if c.unifiedID != strings.TrimSpace(c.unifiedID) {
			return errors.New("连接标识首尾不能有空白")
		}
	}
	c.Listen = raw.Network.SocksListen
	return nil
}

func (c *Config) validateListener() error {
	if c.Mode == "socks" {
		host, port, e := net.SplitHostPort(c.Listen)
		ip, pe := netip.ParseAddr(host)
		n, ne := strconv.Atoi(port)
		if e != nil || pe != nil || !ip.IsLoopback() || ne != nil || n < 0 || n > 65535 {
			return errors.New("network.socks_listen requires a loopback IP and port")
		}
	}
	return nil
}

func (c *Config) applyCertificatePaths(path string) error {
	if c.isPKCS12() {
		if c.ClientKey != "" {
			return errors.New("P12/PFX 证书已包含私钥，请留空 client_certificate.key")
		}
	} else if (c.ClientCert == "") != (c.ClientKey == "") {
		return errors.New("client_certificate.cert and key must be supplied together")
	}
	for _, p := range []*string{&c.CA, &c.ClientCert, &c.ClientKey} {
		if *p != "" && !filepath.IsAbs(*p) {
			*p = filepath.Join(filepath.Dir(path), *p)
		}
	}
	return nil
}
