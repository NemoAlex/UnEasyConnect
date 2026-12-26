// Package easyconnect implements password authentication and the L3
// data channel of the EasyConnect protocol. Wire fields are documented in THIRD_PARTY.md.
package easyconnect

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"uneasyconnect/internal/browserlogin"
	diag "uneasyconnect/internal/diagnostic"
)

// ErrSessionExpired signals an expired session that may be reauthenticated.
var ErrSessionExpired = errors.New("VPN session expired")

// ErrSessionTerminated is an explicit server logout, not a transport failure.
var ErrSessionTerminated = errors.New("EasyConnect 网关已主动结束此会话")

// ErrLoginUnconfirmed prevents replay when the gateway may have received a credential.
var ErrLoginUnconfirmed = errors.New("EasyConnect 登录结果未确认，请手动连接")

// HTTPStatusError never includes the response body, raw headers or URL.
type HTTPStatusError struct {
	Status     int
	retryAfter time.Duration
}

func (e *HTTPStatusError) Error() string { return fmt.Sprintf("VPN HTTP status %d", e.Status) }

type Dialer interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}

var ErrSwitchCaptcha = errors.New("switch captcha mode")
var ErrRefreshCaptcha = errors.New("refresh captcha")

// MaskPhone returns only a validated suffix, never raw gateway text.
func MaskPhone(phone string) string {
	phone = strings.TrimSpace(phone)
	if len(phone) < 5 || strings.Trim(phone, "0123456789+* -()") != "" {
		return ""
	}
	suffix := phone[len(phone)-4:]
	if strings.Trim(suffix, "0123456789") != "" {
		return ""
	}
	return "****" + suffix
}

type Challenge struct {
	OpenCAS          func(context.Context) (string, error) // Optional isolated login window for this gateway.
	WaitForQR        func(onScanned func()) error          // Wait for phone approval while displaying the QR code.
	ResendSMS        func() (SMSResendStatus, error)       // Only for an explicit action during this challenge.
	SMSStatus        SMSResendStatus
	CodeExpiresAt    time.Time // Optional gateway deadline, independent of resend cooldown.
	CanSwitchCaptcha bool
	Message          string
	CanRebindTOTP    bool
	LoginURL         string
	Scan             *browserlogin.Scan
	Recipient        string
	Kind             string
	Image            []byte
	Choices          []string // Ordered labels. Return one-based indices separated by commas.
	Required         int
	RememberDomain   *bool // Optional preference returned with an interactive domain selection.
}
type ChallengeHandler func(context.Context, Challenge) (string, error)
type Options struct {
	NonInteractive   bool // Do not initiate challenges requiring human input.
	DisableSMS       bool // Headless CLI can solve a web captcha but cannot enter an SMS code.
	ChallengeHandler ChallengeHandler
	TOTPSecret       string
	TOTPProvider     func(context.Context) (string, error)
	UnlockCert       func(string) (*tls.Certificate, error)
	CertificateLogin bool
	Certificate      *tls.Certificate
	HID              *DeviceIdentity
	Server           string
	Dialer           Dialer
	Timeout          time.Duration
	Insecure         bool
	RootCAs          *x509.CertPool
	Fingerprints     Fingerprints
}
type Client struct {
	nonInteractive  bool
	disableSMS      bool
	allowBindSMS    bool
	challenge       ChallengeHandler
	totpSecret      string
	totpProvider    func(context.Context) (string, error)
	unlockCert      func(string) (*tls.Certificate, error)
	certLogin       bool
	certificate     *tls.Certificate
	hid             *DeviceIdentity
	cachedHID       *DeviceIdentity
	collectHID      func() (DeviceIdentity, error)
	passwordSession string
	passwordCode    int
	resources       []byte
	resourceView    *Resources
	server          string
	dialer          Dialer
	http            *http.Client
	tls             *tls.Config
	fingerprints    Fingerprints
	session         string
	anonymous       bool
	enrolledAt      time.Time
	timeout         time.Duration
	intermediatesMu sync.RWMutex
	intermediates   *x509.CertPool // Only intermediates from verified HTTPS chains.
}

func New(o Options) (*Client, error) {
	u, err := url.Parse(o.Server)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("server must be https://host[:port]")
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return nil, errors.New("invalid server port")
	}
	if o.Dialer == nil || o.Timeout <= 0 {
		return nil, errors.New("proxy dialer and positive timeout required")
	}
	cfg := o.GatewayTLSConfig()
	cfg.ServerName = u.Hostname()
	tr := &http.Transport{DialContext: o.Dialer.DialContext, TLSClientConfig: cfg, TLSHandshakeTimeout: o.Timeout, ResponseHeaderTimeout: o.Timeout}
	var hidCopy *DeviceIdentity
	if o.HID != nil {
		cp := *o.HID
		hidCopy = &cp
	}
	return &Client{nonInteractive: o.NonInteractive, disableSMS: o.DisableSMS, challenge: o.ChallengeHandler, totpSecret: o.TOTPSecret, totpProvider: o.TOTPProvider, certificate: o.Certificate, unlockCert: o.UnlockCert, certLogin: o.CertificateLogin, hid: hidCopy, server: net.JoinHostPort(u.Hostname(), port), dialer: o.Dialer, timeout: o.Timeout, tls: cfg, fingerprints: o.Fingerprints, http: &http.Client{Transport: tr, Timeout: o.Timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("VPN redirects are not supported") }}}, nil
}
func (c *Client) Close() {
	c.http.CloseIdleConnections()
	c.anonymous = false
	c.session = ""
	c.enrolledAt = time.Time{}
	c.passwordSession = ""
	c.passwordCode = 0
	c.cachedHID = nil
}

func (c *Client) requestRaw(ctx context.Context, method, path string, form url.Values) ([]byte, error) {
	return c.requestUsing(ctx, c.http, method, path, form)
}

func (c *Client) requestUsing(ctx context.Context, client *http.Client, method, path string, form url.Values) ([]byte, error) {
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, method, "https://"+c.server+path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "EasyConnect_windows")
	if c.session != "" {
		req.AddCookie(&http.Cookie{Name: "TWFID", Value: c.session})
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, err := diag.Do(ctx, client, req)
	if err != nil {
		// URL errors can include redirect locations with session credentials.
		var uerr *url.Error
		if errors.As(err, &uerr) {
			err = uerr.Err
		}
		return nil, fmt.Errorf("VPN HTTPS transport: %w", err)
	}
	defer resp.Body.Close()
	if resp.TLS != nil && !c.tls.InsecureSkipVerify {
		c.rememberHTTPSIntermediates(resp.TLS.VerifiedChains)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, &HTTPStatusError{Status: resp.StatusCode, retryAfter: parseRetryAfter(resp.Header.Get("Retry-After"))}
	}
	limit := 1 << 20
	if path == "/por/rclist.csp" {
		limit = 4 << 20
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(b) > limit {
		return nil, errors.New("VPN response too large")
	}
	return b, nil
}

func parseRetryAfter(value string) time.Duration {
	if seconds, err := strconv.ParseUint(value, 10, 32); err == nil {
		return time.Duration(seconds) * time.Second
	}
	if at, err := http.ParseTime(value); err == nil {
		return max(0, time.Until(at))
	}
	return 0
}

func (c *Client) request(ctx context.Context, method, path string, form url.Values) (map[string]string, error) {
	b, err := c.requestRaw(ctx, method, path, form)
	if err != nil {
		return nil, err
	}
	fields, err := parseXML(b)
	if err != nil {
		// Report response shape, never its body or raw headers (which may
		// contain credentials or session tokens).
		kind := "other"
		trimmed := bytes.TrimSpace(bytes.ToLower(b))
		if bytes.HasPrefix(trimmed, []byte("<?xml")) || bytes.HasPrefix(trimmed, []byte("<auth")) {
			kind = "XML-like"
		}
		if bytes.HasPrefix(trimmed, []byte("<!doctype html")) || bytes.HasPrefix(trimmed, []byte("<html")) {
			kind = "HTML"
		}
		return nil, fmt.Errorf("VPN response decode: HTTP %d, %d bytes, %s body: %w", http.StatusOK, len(b), kind, err)
	}
	if code, err := strconv.Atoi(fields["ErrorCode"]); err == nil {
		diag.Printf(ctx, "easyconnect.response code=%d", code)
	}
	return fields, nil
}

func parseXML(b []byte) (map[string]string, error) {
	dec := xml.NewDecoder(bytes.NewReader(b))
	result := map[string]string{}
	var stack []string
	var value strings.Builder
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, errors.New("invalid VPN XML response")
		}
		switch t := tok.(type) {
		case xml.StartElement:
			stack = append(stack, t.Name.Local)
			value.Reset()
		case xml.CharData:
			value.Write([]byte(t))
		case xml.EndElement:
			if len(stack) == 0 {
				return nil, errors.New("invalid VPN XML nesting")
			}
			v := strings.TrimSpace(value.String())
			if v != "" {
				result[t.Name.Local] = v
			}
			stack = stack[:len(stack)-1]
			value.Reset()
		}
	}
	if len(result) == 0 {
		return nil, errors.New("empty VPN XML response")
	}
	return result, nil
}

func validSession(s string) bool {
	if len(s) == 0 || len(s) > 256 {
		return false
	}
	for _, b := range []byte(s) {
		if !(b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '-' || b == '_') {
			return false
		}
	}
	return true
}

// clientDevice mirrors the official client's gDev parameter (mac/linux/win32).
func clientDevice() string {
	switch runtime.GOOS {
	case "darwin":
		return "mac"
	case "windows":
		return "win32"
	default:
		return "linux"
	}
}

// Authentication responses may rotate the session between requests.
func (c *Client) updateAuthSession(fields map[string]string) error {
	if sid := fields["TwfID"]; sid != "" {
		if !validSession(sid) {
			return errors.New("invalid authentication session")
		}
		c.session = sid
	}
	return nil
}

// Password failures never trigger unattended retries. Only an explicit
// CAPTCHA submission can continue a password attempt in the same session.
func (c *Client) Login(ctx context.Context, username, password string) error {
	return c.login(ctx, username, password, false)
}

func (c *Client) login(ctx context.Context, username, password string, verifyOnly bool) (err error) {
	c.anonymous = username == "Anonymous"
	c.session = ""
	c.enrolledAt = time.Time{}
	c.passwordSession = ""
	c.passwordCode = 0
	defer func() {
		if err != nil {
			c.session = ""
		}
	}()
	if !c.certLogin && (username == "" || password == "") {
		return errors.New("username and password required")
	}
	auth, err := c.request(ctx, "GET", "/por/login_auth.csp?apiversion=1", nil)
	if err != nil {
		return err
	}
	if err := loginPolicyError(auth["ErrorCode"]); err != nil {
		return err
	}
	if !validSession(auth["TwfID"]) {
		return errors.New("missing or invalid authentication session")
	}
	c.session = auth["TwfID"]
	c.allowBindSMS = auth["AllowBindSms"] == "1"
	if c.certLogin {
		if verifyOnly {
			return errors.New("EasyConnect 设备登记后请手动重新连接证书账号")
		}
		if auth["StartAuth"] == "5" {
			return errors.New("EasyConnect 网关要求 USB-Key，无法使用文件证书登录")
		}
		reply, err := c.additionalAuth(ctx, map[string]string{"NextService": "auth/logincert"}, false)
		if err != nil {
			return err
		}
		return c.checkPasswordChange(reply)
	}
	methods, err := gatewayMethods(auth)
	if err != nil {
		return err
	}
	if methods.PasswordDisabled {
		return errors.New("EasyConnect 网关已禁用普通账号密码登录，请检测网关并选择其他登录方式")
	}
	if !methods.PasswordAuth {
		return errors.New("EasyConnect 未确认账号密码登录入口，请检测网关并核对登录方式")
	}
	reply, err := c.submitPassword(ctx, auth, username, password, verifyOnly, "")
	if err != nil {
		return err
	}
	if auth["RndImg"] != "1" && newCaptchaRequired(reply) {
		if verifyOnly || c.nonInteractive || c.challenge == nil {
			return errors.New("EasyConnect 网关已启用图形验证码，请核对账号密码后手动连接")
		}
		if err := c.updateAuthSession(reply); err != nil {
			return err
		}
		for _, k := range []string{"CSRF_RAND_CODE", "RSA_ENCRYPT_KEY", "RSA_ENCRYPT_EXP"} {
			if v := reply[k]; v != "" {
				auth[k] = v
			}
		}
		reply, err = c.submitPassword(ctx, auth, username, password, false, "上次登录未通过。提交验证码会用原密码再试一次，密码有误请取消。")
		if err != nil {
			return fmt.Errorf("%w: %w", ErrCaptchaInterrupted, err)
		}
	}
	if err := loginPolicyError(reply["ErrorCode"]); err != nil {
		return err
	}
	if err := radiusError(reply); err != nil {
		return err
	}
	if err := deviceAuthError(reply); err != nil {
		return err
	}
	// An unattended retry must not continue on contradictory success and
	// error fields, even if the gateway also supplied a session or next step.
	if code := reply["ErrorCode"]; verifyOnly && code != "" && code != "1" {
		return errors.New("VPN rejected username/password authentication")
	}
	if err := c.updateAuthSession(reply); err != nil {
		return err
	}
	switch reply["ErrorCode"] {
	case "", "1", "20021", "20029":
	case "2":
		if !hasNextAuth(reply) {
			return errors.New("EasyConnect 网关未返回下一步认证方式")
		}
	default:
		return errors.New("VPN rejected username/password authentication")
	}
	if hasNextAuth(reply) {
		finalReply, err := c.additionalAuth(ctx, reply, verifyOnly)
		if err != nil {
			return err
		}
		if err := c.checkPasswordChange(finalReply); err != nil {
			return err
		}
		return nil
	}
	if err := c.checkPasswordChange(reply); err != nil {
		return err
	}
	if reply["Result"] != "1" {
		return errors.New("VPN rejected username/password authentication")
	}
	return nil
}

func (c *Client) submitPassword(ctx context.Context, auth map[string]string, username, password string, verifyOnly bool, notice string) (map[string]string, error) {
	key, err := passwordKey(auth)
	if err != nil {
		return nil, err
	}
	captcha := ""
	if auth["RndImg"] == "1" || notice != "" {
		if c.nonInteractive || verifyOnly {
			return nil, errors.New("captcha authentication required; reconnect manually")
		}
		for {
			image, e := c.requestRaw(ctx, "GET", "/por/rand_code.csp?apiversion=1", nil)
			if e != nil {
				return nil, e
			}
			captcha, e = c.answer(ctx, Challenge{Kind: "captcha", Image: image, Message: notice})
			if errors.Is(e, ErrRefreshCaptcha) {
				continue
			}
			if e != nil {
				return nil, e
			}
			break
		}
	}
	secret := password
	if code := auth["CSRF_RAND_CODE"]; code != "" {
		secret += "_" + code
	}
	encrypted, err := rsa.EncryptPKCS1v15(rand.Reader, key, []byte(secret))
	if err != nil {
		return nil, errors.New("cannot encrypt password using gateway key")
	}

	// Headers are written before the form body. Once that starts, a failed
	// write or a lost reply cannot prove the gateway did not process the form.
	// Dial and TLS errors before this point retain their usual handling.
	var started atomic.Bool
	postCtx := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		WroteHeaders: func() { started.Store(true) },
	})
	reply, err := c.request(postCtx, "POST", "/por/login_psw.csp?anti_replay=1&encrypt=1&type=cs&dev="+clientDevice(), url.Values{"svpn_name": {username}, "svpn_password": {hex.EncodeToString(encrypted)}, "svpn_rand_code": {captcha}, "svpn_req_randcode": {auth["CSRF_RAND_CODE"]}, "mitm": {""}})
	if err != nil {
		if started.Load() {
			return nil, fmt.Errorf("%w: %w", ErrLoginUnconfirmed, err)
		}
		return nil, err
	}
	return reply, nil
}

func (c *Client) checkPasswordChange(reply map[string]string) error {
	if requiresPasswordChange(reply) {
		code, _ := strconv.Atoi(reply["pwpErrorCode"])
		session := reply["TwfID"]
		if session == "" {
			session = c.session
		}
		if !validSession(session) {
			return errors.New("invalid password-change session")
		}
		c.passwordSession = session
		c.passwordCode = code
		return &PasswordChangeRequired{Code: code}
	}
	return nil
}
