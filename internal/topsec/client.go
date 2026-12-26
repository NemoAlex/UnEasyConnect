package topsec

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"

	diag "uneasyconnect/internal/diagnostic"
	"uneasyconnect/internal/easyconnect"
)

type Client struct {
	method                   string
	oauthURL                 string
	passwordChangePending    bool
	passwordChangeAttempted  bool
	passwordChangeCredential [32]byte
	entry                    *url.URL
	http                     *http.Client
	opts                     easyconnect.Options
	authHTTP                 *http.Client
	session                  string
	pendingSession           string
	loginInfo                []byte
	deviceCode               string
	dataEndpoint             string
	dataProtocol             string
	caPEM                    []byte
	tunnel                   *packetConn
	attempted                bool
	authEndpoint             *url.URL
	captchaAutomatic         bool
	captchaRequired          bool
	captchaFetched           bool
	closed                   bool
}
type ProbeResult struct {
	AuthConfig
	LoginMethod    string `json:"login_method,omitempty"`
	AuthEndpoint   string `json:"auth_endpoint"`
	DataEndpoint   string `json:"data_endpoint"`
	TLSVersion     string `json:"portal_tls_version"`
	CipherSuite    string `json:"portal_cipher_suite"`
	LoginSupported bool   `json:"login_supported"`
	Limitation     string `json:"limitation"`
}

func gatewayTLSConfig(o easyconnect.Options) *tls.Config {
	cfg := o.GatewayTLSConfig()
	// Some TopWebServer portals require RSA key exchange, disabled by Go's
	// defaults. Limit the explicit compatibility suites to AES, never RC4/3DES.
	for _, s := range tls.CipherSuites() {
		cfg.CipherSuites = append(cfg.CipherSuites, s.ID)
	}
	cfg.CipherSuites = append(cfg.CipherSuites, tls.TLS_RSA_WITH_AES_128_CBC_SHA256, tls.TLS_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_RSA_WITH_AES_256_GCM_SHA384, tls.TLS_RSA_WITH_AES_128_CBC_SHA, tls.TLS_RSA_WITH_AES_256_CBC_SHA)
	return cfg
}

func New(o easyconnect.Options) (*Client, error) {
	return NewWithMethod(o, "")
}

func NewWithMethod(o easyconnect.Options, method string) (*Client, error) {
	switch method {
	case "password":
		method = ""
	case "", "sms", "qrcode", "oauth2":
	case "cert", "twofactor", "qywechat", "dingtalk":
		if o.Insecure {
			return nil, errors.New("TopSAP 证书和第三方扫码登录需要开启网关证书验证")
		}
	default:
		return nil, errors.New("TopSAP 登录方式无效")
	}
	validator, err := easyconnect.New(o)
	if err != nil {
		return nil, err
	}
	validator.Close()
	u, _ := url.Parse(o.Server)
	cfg := gatewayTLSConfig(o)
	tr := &http.Transport{DialContext: o.Dialer.DialContext, TLSClientConfig: cfg, TLSHandshakeTimeout: o.Timeout, ResponseHeaderTimeout: o.Timeout, MaxResponseHeaderBytes: 64 << 10}
	jar, _ := cookiejar.New(nil)
	return &Client{method: method, entry: u, opts: o, http: &http.Client{Transport: tr, Jar: jar, Timeout: o.Timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("TopSAP redirects are not supported") }}}, nil
}
func (c *Client) Close() {
	if c.tunnel != nil {
		c.tunnel.Close()
	}
	c.http.CloseIdleConnections()
	if c.authHTTP != nil {
		c.authHTTP.CloseIdleConnections()
	}
	c.session = ""
	c.pendingSession = ""
	c.loginInfo = nil
	c.opts.Certificate = nil
	c.opts.UnlockCert = nil
	c.oauthURL = ""
	c.closed = true
	c.passwordChangePending = false
	c.passwordChangeCredential = [32]byte{}
	c.captchaFetched = false
	c.http.Jar = nil
	if c.authHTTP != nil {
		c.authHTTP.Jar = nil
	}
}
func (c *Client) Probe(ctx context.Context) (ProbeResult, error) {
	var result ProbeResult
	u := *c.entry
	u.Path = "/vone/login/auth_param"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return result, err
	}
	res, err := diag.Do(ctx, c.http, req)
	if err != nil {
		return result, fmt.Errorf("TopSAP pre-authentication: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return result, fmt.Errorf("TopSAP auth configuration: %w", &easyconnect.HTTPStatusError{Status: res.StatusCode})
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, (1<<20)+1))
	if err != nil {
		return result, err
	}
	result.AuthConfig, err = ParseAuthConfig(b)
	if err != nil {
		return result, err
	}
	result.AuthEndpoint, result.DataEndpoint, err = result.AuthConfig.Endpoints(c.entry)
	if err != nil {
		return result, err
	}
	if res.TLS != nil {
		result.TLSVersion = tls.VersionName(res.TLS.Version)
		result.CipherSuite = tls.CipherSuiteName(res.TLS.CipherSuite)
	}
	result.LoginMethod = c.method
	result.LoginSupported = result.LoginPolicyError() == nil
	result.Limitation = "NG only. SMS, QR and browser SSO availability requires interactive login. Data tunnel requires SM4 and compression off. IPv4 split ACL routes only."
	return result, nil
}
