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
	"math/big"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ErrSessionExpired signals that HTTPS keepalive no longer accepts this session.
var ErrSessionExpired = errors.New("VPN session keepalive rejected")

// HTTPStatusError carries only the status, never the response body or URL.
type HTTPStatusError struct{ Status int }

func (e *HTTPStatusError) Error() string { return fmt.Sprintf("VPN HTTP status %d", e.Status) }

type Dialer interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}
type Challenge struct {
	Kind  string
	Image []byte
}
type ChallengeHandler func(context.Context, Challenge) (string, error)
type Options struct {
	NonInteractive   bool // Do not initiate challenges requiring human input.
	ChallengeHandler ChallengeHandler
	TOTPSecret       string
	Certificate      *tls.Certificate
	HID              *DeviceIdentity
	Server           string
	Dialer           Dialer
	Timeout          time.Duration
	Insecure         bool
	RootCAs          *x509.CertPool
}
type Client struct {
	nonInteractive  bool
	challenge       ChallengeHandler
	totpSecret      string
	certificate     *tls.Certificate
	hid             *DeviceIdentity
	cachedHID       *DeviceIdentity
	collectHID      func() (DeviceIdentity, error)
	passwordSession string
	passwordCode    int
	resources       []byte
	server          string
	dialer          Dialer
	http            *http.Client
	tls             *tls.Config
	session         string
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
	cfg := &tls.Config{ServerName: u.Hostname(), RootCAs: o.RootCAs, InsecureSkipVerify: o.Insecure, MinVersion: tls.VersionTLS12}
	tr := &http.Transport{DialContext: o.Dialer.DialContext, TLSClientConfig: cfg, TLSHandshakeTimeout: o.Timeout, ResponseHeaderTimeout: o.Timeout}
	var hidCopy *DeviceIdentity
	if o.HID != nil {
		cp := *o.HID
		hidCopy = &cp
	}
	return &Client{nonInteractive: o.NonInteractive, challenge: o.ChallengeHandler, totpSecret: o.TOTPSecret, certificate: o.Certificate, hid: hidCopy, server: net.JoinHostPort(u.Hostname(), port), dialer: o.Dialer, timeout: o.Timeout, tls: cfg, http: &http.Client{Transport: tr, Timeout: o.Timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("VPN redirects are not supported") }}}, nil
}
func (c *Client) Close() {
	c.http.CloseIdleConnections()
	c.session = ""
	c.enrolledAt = time.Time{}
	c.passwordSession = ""
	c.passwordCode = 0
	c.cachedHID = nil
}

func (c *Client) requestRaw(ctx context.Context, method, path string, form url.Values) ([]byte, error) {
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
	resp, err := c.http.Do(req)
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
		return nil, &HTTPStatusError{Status: resp.StatusCode}
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if err != nil {
		return nil, err
	}
	if len(b) > 1<<20 {
		return nil, errors.New("VPN response too large")
	}
	return b, nil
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

// Login is intentionally single-attempt: MFA and incorrect credentials must
// never cause unattended retries that could lock an account.
func (c *Client) Login(ctx context.Context, username, password string) error {
	return c.login(ctx, username, password, false)
}

func (c *Client) login(ctx context.Context, username, password string, verifyOnly bool) (err error) {
	c.session = ""
	c.enrolledAt = time.Time{}
	c.passwordSession = ""
	c.passwordCode = 0
	defer func() {
		if err != nil {
			c.session = ""
		}
	}()
	if username == "" || password == "" {
		return errors.New("username and password required")
	}
	auth, err := c.request(ctx, "GET", "/por/login_auth.csp?apiversion=1", nil)
	if err != nil {
		return err
	}
	if !validSession(auth["TwfID"]) {
		return errors.New("missing or invalid authentication session")
	}
	c.session = auth["TwfID"]
	captcha := ""
	if auth["RndImg"] == "1" {
		if c.nonInteractive || verifyOnly {
			return errors.New("captcha authentication required; reconnect manually")
		}
		image, e := c.requestRaw(ctx, "GET", "/por/rand_code.csp?apiversion=1", nil)
		if e != nil {
			return e
		}
		captcha, e = c.answer(ctx, Challenge{Kind: "captcha", Image: image})
		if e != nil {
			return e
		}
	}
	modulus, ok := new(big.Int).SetString(auth["RSA_ENCRYPT_KEY"], 16)
	if !ok || modulus.BitLen() < 1024 || modulus.BitLen() > 8192 {
		return errors.New("invalid VPN RSA key")
	}
	exponent := 65537
	if s := auth["RSA_ENCRYPT_EXP"]; s != "" {
		exponent, err = strconv.Atoi(s)
		if err != nil || exponent < 3 || exponent%2 == 0 || exponent > 2147483647 {
			return errors.New("invalid VPN RSA exponent")
		}
	}
	secret := password
	if code := auth["CSRF_RAND_CODE"]; code != "" {
		secret += "_" + code
	}
	encrypted, err := rsa.EncryptPKCS1v15(rand.Reader, &rsa.PublicKey{N: modulus, E: exponent}, []byte(secret))
	if err != nil {
		return errors.New("cannot encrypt password using gateway key")
	}
	c.session = auth["TwfID"]
	reply, err := c.request(ctx, "POST", "/por/login_psw.csp?anti_replay=1&encrypt=1&type=cs&dev="+clientDevice(), url.Values{"svpn_name": {username}, "svpn_password": {hex.EncodeToString(encrypted)}, "svpn_rand_code": {captcha}, "svpn_req_randcode": {auth["CSRF_RAND_CODE"]}, "mitm": {""}})
	if err != nil {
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

func (c *Client) checkPasswordChange(reply map[string]string) error {
	if code, parseErr := strconv.Atoi(reply["pwpErrorCode"]); parseErr == nil && code > 0 && code != 4 && reply["ErrorCode"] == "1" {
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

func (c *Client) KeepAlive(ctx context.Context) error {
	if c.session == "" {
		return errors.New("not authenticated")
	}
	reply, err := c.request(ctx, "GET", "/por/update_session.csp?apiversion=1&twfid="+url.QueryEscape(c.session), nil)
	if err != nil {
		return err
	}
	if reply["ErrorCode"] != "1" || reply["Message"] != "success" {
		return ErrSessionExpired
	}
	return nil
}

// Probe reads only the public pre-authentication endpoint. Session identifiers
// and cryptographic material are deliberately excluded from the result.
type ProbeResult struct {
	Version         string `json:"version"`
	PasswordAuth    bool   `json:"password_auth"`
	CaptchaRequired bool   `json:"captcha_required"`
}

func (c *Client) Probe(ctx context.Context) (ProbeResult, error) {
	fields, err := c.request(ctx, "GET", "/por/login_auth.csp?apiversion=1", nil)
	if err != nil {
		return ProbeResult{}, err
	}
	n, ok := new(big.Int).SetString(fields["RSA_ENCRYPT_KEY"], 16)
	if !validSession(fields["TwfID"]) || !ok || n.BitLen() < 1024 || n.BitLen() > 8192 {
		return ProbeResult{}, errors.New("endpoint did not return valid EasyConnect password authentication fields")
	}
	return ProbeResult{Version: fields["VPNVERSION"], PasswordAuth: true, CaptchaRequired: fields["RndImg"] == "1"}, nil
}
