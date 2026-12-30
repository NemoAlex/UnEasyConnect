// Package config owns the on-disk configuration schema and its capabilities.
package config

type SSHOptions struct {
	Host           string `yaml:"host,omitempty"`
	ConfigFile     string `yaml:"config_file,omitempty"`
	Port           string `yaml:"port,omitempty"`
	Username       string `yaml:"username,omitempty"`
	Password       string `yaml:"password,omitempty"`
	IdentityFile   string `yaml:"identity_file,omitempty"`
	Passphrase     string `yaml:"passphrase,omitempty"`
	KnownHostsFile string `yaml:"known_hosts_file,omitempty"`
	Fingerprint    string `yaml:"fingerprint,omitempty"`
}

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
		} `yaml:"routes"`
		DNS struct {
			Mode    string   `yaml:"mode"`
			Servers []string `yaml:"servers"`
			Domains []string `yaml:"domains"`
		} `yaml:"dns"`
	} `yaml:"network"`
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
	if o == nil {
		return false
	}
	switch o.LoginMethod {
	case "dingtalk", "govDingtalk", "feishu", "qywechat":
		return true
	}
	return false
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

func (p Profile) LoginMethod() string {
	v := p.VPN
	switch {
	case v.Protocol == "atrust" && v.ATrust != nil:
		return v.ATrust.LoginMethod
	case v.Protocol == "topsec" && v.Topsec != nil:
		return v.Topsec.LoginMethod
	case v.Protocol == "easyconnect" && v.EasyConnect != nil:
		return v.EasyConnect.LoginMethod
	}
	return ""
}

func SupportsUnified(protocol, method string) bool {
	return protocol == "ssh" || (protocol == "easyconnect" || protocol == "atrust") && (method == "" || method == "password")
}

const UnifiedRequirement = "SOCKS5共享端口支持 SSH 隧道、EasyConnect 或 aTrust 账号密码登录"
