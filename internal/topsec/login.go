package topsec

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"strconv"
	"strings"

	"gitee.com/Trisia/gotlcp/tlcp"
	"github.com/emmansun/gmsm/sm2"
	diag "uneasyconnect/internal/diagnostic"
)

// ErrLoginUnconfirmed prevents automatic replay of a possibly submitted password.
var ErrLoginUnconfirmed = errors.New("TopSAP 登录结果未确认，请手动连接")

// AuthError exposes a numeric status and fixed local guidance, never response text/cookies.
type AuthError struct{ Code int }

// CaptchaPending allows one interactive continuation, never a password retry.
func (c *Client) CaptchaPending() bool { return c.captchaRequired && !c.attempted }

func (e *AuthError) Error() string {
	reason, ok := authErrorReasons[e.Code]
	if !ok {
		reason = "认证被拒绝或需要额外认证"
	}
	message := fmt.Sprintf("TopSAP：%s（错误码 %d）；未自动重试", reason, e.Code)
	switch e.Code {
	case -40022, -40023, -40024, -40199:
		message += "；请在桌面版或交互式终端中设置新密码，成功后客户端会自动更新 vpn.password"
	}
	return message
}

// Meanings verified against the supplied official Linux client's zh_cn.js.
// Keep messages local: gateway responses can contain credentials or cookies.
var authErrorReasons = map[int]string{
	-40000: "无法连接 VPN 服务器",
	-40014: "用户名或密码为空",
	-40016: "请输入图形验证码",
	-40018: "图形验证码错误",
	-40019: "账号已被锁定",
	-40020: "账号已被临时锁定",
	-40021: "登录 IP 地址不被允许",
	-40022: "密码已过期，需要修改密码",
	-40023: "密码过于简单，需要修改密码",
	-40024: "首次登录，需要修改初始密码",
	-40025: "用户名或密码不正确，认证失败",
	-40026: "密码错误",
	-40027: "需要客户端证书认证",
	-40029: "无法创建登录会话",
	-40030: "SSL 连接无效",
	-40031: "未提交客户端证书",
	-40034: "双因子认证需要提供密码",
	-40037: "修改密码失败",
	-40038: "用户数量已达上限",
	-40039: "需要短信验证码或 RADIUS 口令，请手动连接",
	-40042: "短信发送失败",
	-40044: "动态验证码已过期",
	-40045: "动态验证码校验失败",
	-40046: "无法获取认证服务器",
	-40047: "动态验证码校验失败",
	-40053: "可信认证失败",
	-40054: "可信认证及设备标识校验失败",
	-40055: "设备特征码校验失败，可能需要管理员审核",
	-40226: "新密码不符合 VPN 服务器密码策略",
	-40058: "新密码长度不足",
	-40059: "新密码需要包含大写字母",
	-40060: "新密码需要包含小写字母",
	-40061: "新密码需要包含数字",
	-40062: "新密码需要包含符号",
	-40063: "新密码不能包含用户名",
	-40064: "账号不允许修改密码",
	-40077: "账号已在其他设备登录，请手动连接并确认是否结束旧会话",
	-40078: "原密码错误，无法修改密码",
	-40079: "VPN 服务器不允许密码认证",
	-40080: "用户名或密码错误",
	-40081: "用户名或密码错误",
	-40082: "客户端证书认证失败",
	-40091: "账号已过期",
	-40094: "无法连接认证服务器",
	-40095: "与认证服务器通信失败",
	-40144: "VPN 服务器尚未收到扫码确认",
	-40145: "登录二维码无效",
	-40146: "登录二维码已过期，请重新连接",
	-40190: "需要绑定 TOTP，请手动连接并用身份验证器扫码",
	-40191: "动态验证码验证失败",
	-40192: "需要 TOTP 动态口令，请手动连接或配置 vpn.totp_secret",
	-40193: "离线时间超限，账号已被禁用",
	-40199: "管理员要求修改密码",
	-40201: "动态口令认证失败",
	-40203: "登录设备数量已达上限",
	-40204: "证书已过期",
	-40254: "浏览器登录已超时，请重新连接",
}

// Login performs one NG login and its requested continuations.
// Unsupported policies stop before credentials are sent.
// HASH is empty for a fresh, unbound client. S_CODE
// identifies this client instance using 16 random bytes, encoded as Base64.
// Session state remains private and is never included in diagnostic output.
func (c *Client) Login(ctx context.Context, user, password string, caPEM []byte) error {
	return c.login(ctx, user, password, "", caPEM)
}

// SetDeviceID selects the caller's stable 16-byte device identity, expressed as
// 32 hex characters. It must be set before any authentication attempt.
func (c *Client) SetDeviceID(id string) error {
	if c.closed || c.attempted || c.deviceCode != "" {
		return errors.New("TopSAP device identity is already fixed")
	}
	b, err := hex.DecodeString(id)
	if err != nil || len(b) != 16 {
		return errors.New("TopSAP device identity must be 32 hex characters")
	}
	c.deviceCode = base64.StdEncoding.EncodeToString(b)
	return nil
}

// LoginWithCaptcha submits a human-entered answer for the image most recently
// fetched by this Client. It never fetches a replacement or retries a POST.
func (c *Client) LoginWithCaptcha(ctx context.Context, user, password, answer string, caPEM []byte) error {
	if answer == "" || len(answer) > 31 || strings.ContainsAny(answer, "\x00\r\n") {
		return errors.New("invalid TopSAP captcha answer")
	}
	if !c.captchaFetched {
		return errors.New("fetch a TopSAP captcha on this client first")
	}
	return c.login(ctx, user, password, answer, caPEM)
}

func (c *Client) login(ctx context.Context, user, password, answer string, caPEM []byte) error {
	if c.attempted {
		return errors.New("TopSAP client already used for login; automatic credential retries are disabled")
	}
	if c.method != "" && c.method != "cert" && c.method != "twofactor" && (c.opts.NonInteractive || c.opts.ChallengeHandler == nil) {
		return errors.New("TopSAP 当前登录方式需要桌面版或交互式终端，请手动连接")
	}
	if c.method == "" && (user == "" || password == "" || strings.ContainsAny(user+password, "\x00\r\n")) {
		return errors.New("invalid TopSAP credentials")
	}
	if c.method == "twofactor" && (password == "" || strings.ContainsAny(user+password, "\x00\r\n")) {
		return errors.New("TopSAP 证书加密码登录需要有效密码")
	}
	if c.method == "sms" && !validSMSValue(user) {
		return errors.New("TopSAP 需要有效的用户名或手机号")
	}
	if err := c.prepareAuth(ctx, caPEM); err != nil {
		return err
	}
	if c.captchaRequired && answer == "" {
		return &AuthError{Code: -40016}
	}
	if c.deviceCode == "" {
		var id [16]byte
		if _, err := rand.Read(id[:]); err != nil {
			return errors.New("cannot generate TopSAP client identity")
		}
		c.deviceCode = base64.StdEncoding.EncodeToString(id[:])
	}
	c.attempted = true
	c.captchaFetched = false
	switch c.method {
	case "sms":
		return c.loginSMS(ctx, user, answer)
	case "qrcode", "oauth2":
		return c.loginApproval(ctx)
	case "qywechat", "dingtalk":
		return c.loginProvider(ctx)
	case "cert", "twofactor":
		return c.loginCertificate(ctx, user, password)
	}
	form := passwordForm(user, password)
	if answer != "" {
		form.Set("Gid", answer)
	}
	path := "/vone/login/user_pswd"
	var submittedCode, submittedTOTP bool
	for {
		form.Set("S_CODE", c.deviceCode)
		b, headers, err := c.submitLogin(ctx, path, form)
		if err != nil {
			return err
		}
		cookies := (&http.Response{Header: headers}).Cookies()
		session, err := parseLoginResponse(b, cookies)
		if err == nil {
			c.session = session
			c.loginInfo = append([]byte(nil), b...)
			return nil
		}
		var ae *AuthError
		if !errors.As(err, &ae) {
			return err
		}
		diag.Printf(ctx, "topsec.response code=%d", ae.Code)
		// Each continuation is single-use. Never replay a code, a captcha or a
		// confirmed takeover, even when the gateway repeats the same status.
		switch {
		case ae.Code == -40039 && !submittedCode:
			submittedCode = true
			form, err = c.challengeForm(ctx, ae, user, b, cookies)
		case (ae.Code == -40190 || ae.Code == -40192) && !submittedTOTP:
			submittedTOTP = true
			form, err = c.totpForm(ctx, ae, user, password, b)
		case ae.Code == -40077 && path != reloginPath:
			if err := c.confirmRelogin(ctx, ae, reloginPath); err != nil {
				return err
			}
			path = reloginPath
			form = passwordForm(user, password)
			continue
		default:
			if ae.RequiresPasswordChange() && !c.passwordChangeAttempted {
				c.passwordChangePending = true
				c.passwordChangeCredential = credentialDigest(user, password)
			}
			// Only the initial password submission may request a missing image.
			if answer == "" && !submittedCode && !submittedTOTP && path != reloginPath &&
				(ae.Code == -40016 || (c.captchaAutomatic && ae.Code == -40026)) {
				c.captchaRequired = true
				c.attempted = false
			}
			return ae
		}
		if err != nil {
			return err
		}
	}
}

func (c *Client) prepareAuth(ctx context.Context, caPEM []byte) error {
	if c.closed {
		return errors.New("TopSAP client is closed")
	}
	if c.authEndpoint != nil {
		return nil
	}
	p, err := c.Probe(ctx)
	if err != nil {
		return err
	}
	if err := p.LoginPolicyError(); err != nil {
		return err
	}
	c.authHTTP = c.http
	if c.method == "cert" || c.method == "twofactor" {
		if err := c.loadCertificate(ctx); err != nil {
			return err
		}
		if p.AuthProtocol == "0" {
			// Present the selected TLS identity only for this authentication
			// endpoint. Probing and the data tunnel keep the original transport.
			tr := c.http.Transport.(*http.Transport).Clone()
			if _, ok := c.opts.Certificate.PrivateKey.(*rsa.PrivateKey); ok {
				tr.TLSClientConfig.Certificates = []tls.Certificate{*c.opts.Certificate}
			}
			c.authHTTP = &http.Client{Transport: tr, Timeout: c.opts.Timeout, Jar: c.http.Jar, CheckRedirect: c.http.CheckRedirect}
		}
	}
	if p.AuthProtocol == "1" {
		cfg, e := c.gatewayTLCPConfig(caPEM)
		if e != nil {
			return e
		}
		if c.method == "cert" || c.method == "twofactor" {
			pair := c.opts.Certificate
			if _, ok := pair.PrivateKey.(*sm2.PrivateKey); ok {
				cfg.Certificates = []tlcp.Certificate{{Certificate: pair.Certificate, PrivateKey: pair.PrivateKey}}
			}
		}
		tr := &http.Transport{DialTLSContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if address != p.AuthEndpoint {
				return nil, errors.New("unexpected TopSAP authentication endpoint")
			}
			return DialTLCP(ctx, c.opts.Dialer, address, c.opts.Timeout, cfg)
		}, ResponseHeaderTimeout: c.opts.Timeout, MaxResponseHeaderBytes: 64 << 10, DisableKeepAlives: true}
		c.authHTTP = &http.Client{Transport: tr, Timeout: c.opts.Timeout, Jar: c.http.Jar, CheckRedirect: c.http.CheckRedirect}
	}
	endpoint := &url.URL{Scheme: "https", Host: p.AuthEndpoint}
	// Initialize portal cookies on the same host before submitting the selected login.
	if _, _, err = c.authRequest(ctx, endpoint, "/", nil); err != nil {
		return err
	}
	c.authEndpoint = endpoint
	c.oauthURL = p.oauthURL
	c.dataEndpoint = p.DataEndpoint
	c.dataProtocol = p.DataProtocol
	c.caPEM = append([]byte(nil), caPEM...)
	c.captchaRequired = p.Captcha == "on" && (c.method == "" || c.method == "sms")
	c.captchaAutomatic = p.Captcha == "auto"
	return nil
}

func (c *Client) authRequest(ctx context.Context, endpoint *url.URL, path string, form url.Values) ([]byte, []*http.Cookie, error) {
	b, h, err := c.authRequestWithHeaders(ctx, endpoint, path, form)
	if err != nil {
		return nil, nil, err
	}
	return b, (&http.Response{Header: h}).Cookies(), nil
}

// Redirect parse errors can contain the full Location header. Keep the
// underlying transport error for cancellation and certificate handling.
type sensitiveLoginError struct{ cause error }

func (e *sensitiveLoginError) Error() string { return "TopSAP 登录请求失败，未重试" }
func (e *sensitiveLoginError) Unwrap() error { return e.cause }

func (c *Client) authRequestWithHeaders(ctx context.Context, endpoint *url.URL, path string, form url.Values) ([]byte, http.Header, error) {
	u := *endpoint
	u.Path, u.RawQuery, _ = strings.Cut(path, "?")
	method := http.MethodGet
	var body io.Reader
	if form != nil {
		method = http.MethodPost
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("User-Agent", "VONE-AUTH,"+runtime.GOOS+","+runtime.GOARCH+",CLIENT,UnEasyConnect,NULL,NULL,VERSION=0.1")
	// The transport can use the advertised TLCP port while HTTP authority
	// remains the configured portal. Verified against official Linux traffic.
	req.Host = c.entry.Host
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		origin := c.entry.Scheme + "://" + c.entry.Host
		req.Header.Set("Origin", origin)
		referer := "/vone/login/user_pswd/"
		switch c.method {
		case "sms":
			referer = strings.TrimSuffix(u.Path, "_r") + "/"
		case "qrcode", "oauth2", "qywechat", "dingtalk", "cert", "twofactor":
			referer = "/"
		}
		req.Header.Set("Referer", origin+referer)
		req.GetBody = nil
	}
	client := c.authHTTP
	// The WeCom callback may issue a one-use redirect. Read it without
	// sending a session identifier, query or cookie to another origin.
	callback := c.method == "qywechat" && u.Path == providerPath && form == nil
	if callback {
		local := *client
		local.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		client = &local
	}
	res, err := diag.Do(ctx, client, req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		if u.RawQuery != "" {
			return nil, nil, &sensitiveLoginError{err}
		}
		return nil, nil, fmt.Errorf("TopSAP authentication transport failed (submission may have occurred; not retried): %w", err)
	}
	defer res.Body.Close()
	if callback && (res.StatusCode == http.StatusFound || res.StatusCode == http.StatusSeeOther) {
		return nil, res.Header.Clone(), nil
	}
	if res.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("TopSAP authentication HTTP %d; not retried", res.StatusCode)
	}
	if callback {
		// Only a redirect can issue a session via Location. On a 200 the
		// gateway's login status must be checked before accepting a session.
		res.Header.Del("Location")
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, (1<<20)+1))
	if err != nil {
		return nil, nil, err
	}
	if len(b) > 1<<20 {
		return nil, nil, errors.New("TopSAP authentication response too large")
	}
	return b, res.Header.Clone(), nil
}

// Some non-password endpoints quote their status. Never treat an absent
// status as success or pass through a gateway-supplied error message.
func loginStatus(body []byte) (int, error) {
	var r struct{ Ret json.Number }
	if json.Unmarshal(body, &r) == nil {
		if n, err := strconv.Atoi(r.Ret.String()); err == nil {
			return n, nil
		}
	}
	return 0, errors.New("TopSAP 无法识别登录状态，请手动重新连接")
}

func (c *Client) submitLogin(ctx context.Context, path string, form url.Values) ([]byte, http.Header, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	body, headers, err := c.authRequestWithHeaders(ctx, c.authEndpoint, path, form)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrLoginUnconfirmed, err)
	}
	return body, headers, nil
}

// Some native endpoints put the result only in X-sv-ret.
func responseStatus(b []byte, h http.Header) (int, error) {
	values := h.Values("X-sv-ret")
	if len(values) == 0 {
		return loginStatus(b)
	}
	invalid := errors.New("TopSAP 返回的登录状态无效或不一致")
	code, err := strconv.Atoi(strings.TrimSpace(values[0]))
	if len(values) != 1 || err != nil {
		return 0, invalid
	}
	var result struct{ Ret json.RawMessage }
	if json.Unmarshal(b, &result) == nil && result.Ret != nil {
		if n, err := loginStatus(b); err != nil || n != code {
			return 0, invalid
		}
	}
	return code, nil
}

func parseLoginResponse(b []byte, cookies []*http.Cookie) (string, error) {
	var r struct {
		Ret *int `json:"Ret"`
		sessionReply
	}
	if json.Unmarshal(b, &r) != nil || r.Ret == nil {
		return "", errors.New("unrecognized TopSAP authentication response; not retried")
	}
	if *r.Ret != 0 {
		return "", &AuthError{Code: *r.Ret}
	}
	return resolveSession(cookies, r.Session, r.UserParam.Session)
}

// NG maps VERSION_NG (3) to GetServerVersion()==5. The portal and
// IsBase64Needed/GetVaildCharacter agree on Base64 UTF-8 then URL encoding.
func passwordForm(user, password string) url.Values {
	return url.Values{"U": {base64.StdEncoding.EncodeToString([]byte(user))}, "P": {base64.StdEncoding.EncodeToString([]byte(password))}, "HASH": {""}, "S_CODE": {""}, "AUTH_CODE": {""}}
}

func (p ProbeResult) LoginPolicyError() error {
	switch {
	case p.Version != "ngvone":
		return errors.New("TopSAP 仅支持 NG 型 VPN 服务器（ngvone）")
	case p.ClientCheck != "off":
		return errors.New("TopSAP VPN 服务器要求登录前客户端检查，当前不支持，请使用官方客户端")
	case p.LoginMethod == "" && p.Password != "on":
		return errors.New("TopSAP VPN 服务器未开启账号密码登录")
	case p.LoginMethod == "cert" && p.Certificate != "on":
		return errors.New("TopSAP VPN 服务器未开启用户证书登录")
	case p.LoginMethod == "twofactor" && p.TwoFactor != "on":
		return errors.New("TopSAP VPN 服务器未开启证书加密码登录")
	case p.LoginMethod == "dingtalk" || p.LoginMethod == "qywechat":
		if p.OAuthSwitch != "on" || p.oauthURL == "" || (p.Provider == "dingtalk") != (p.LoginMethod == "dingtalk") {
			return errors.New("TopSAP VPN 服务器未提供选中的第三方扫码方式")
		}
	}
	if (p.LoginMethod == "" || p.LoginMethod == "sms") && p.Captcha != "auto" && p.Captcha != "off" && p.Captcha != "on" {
		return errors.New("TopSAP VPN 服务器的图形验证码策略不受支持")
	}
	return nil
}
