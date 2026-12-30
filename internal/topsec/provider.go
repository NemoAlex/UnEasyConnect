package topsec

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"

	"uneasyconnect/internal/browserlogin"
	"uneasyconnect/internal/protocol"
)

const providerPath = "/vone/login/oauth2"

func samePortal(u, portal *url.URL) bool {
	port := u.Port()
	if port == "" {
		port = "443"
	}
	return u.Scheme == "https" && u.User == nil && strings.EqualFold(u.Hostname(), portal.Hostname()) && port == portal.Port() && u.Fragment == ""
}

func providerEntry(raw, method string, portal *url.URL) (*url.URL, error) {
	invalid := errors.New("TopSAP 第三方登录地址无效或与选择的方式不匹配")
	if raw == "" || len(raw) > 8192 || strings.ContainsAny(raw, "\\<>\" ") || strings.IndexFunc(raw, unicode.IsControl) >= 0 {
		return nil, invalid
	}
	// The gateway returns a URL prefix. sv_init.js appends this client marker.
	u, err := url.Parse(raw + "eleclient")
	if err != nil || u.Scheme != "https" || u.User != nil || u.Hostname() == "" || u.Fragment != "" {
		return nil, invalid
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil || len(q["state"]) > 1 {
		return nil, invalid
	}
	if samePortal(u, portal) {
		return u, nil
	}
	if u.Port() != "" && u.Port() != "443" {
		return nil, invalid
	}
	switch strings.ToLower(u.Hostname()) {
	case "open.work.weixin.qq.com", "open.weixin.qq.com", "login.work.weixin.qq.com":
		if method == "qywechat" {
			return u, nil
		}
	case "login.dingtalk.com", "oapi.dingtalk.com":
		if method == "dingtalk" {
			return u, nil
		}
	}
	return nil, invalid
}

func providerCallback(raw string, entry, portal *url.URL) (url.Values, error) {
	invalid := errors.New("TopSAP 扫码回调与当前 VPN 服务器或登录请求不匹配，请重新登录")
	if len(raw) > 8192 || strings.ContainsAny(raw, "\\#") {
		return nil, invalid
	}
	u, err := url.Parse(raw)
	if err != nil || !samePortal(u, portal) || u.EscapedPath() != providerPath {
		return nil, invalid
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil || len(q["code"]) != 1 || !validToken(q.Get("code")) || len(q["state"]) > 1 || q.Has("error") || q.Has(sessionCookie) {
		return nil, invalid
	}
	if expected := entry.Query().Get("state"); expected != "" && expected != q.Get("state") {
		return nil, invalid
	}
	values := url.Values{"code": {q.Get("code")}}
	if q.Has("state") {
		values.Set("state", q.Get("state"))
	}
	return values, nil
}

func (c *Client) loginProvider(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	portal := c.portalURL()
	entry, err := providerEntry(c.oauthURL, c.method, &portal)
	if err != nil {
		return err
	}
	name := "企业微信扫码登录"
	if c.method == "dingtalk" {
		name = "钉钉扫码登录"
	}
	ch := protocol.Challenge{Kind: "oauth2", Message: name, LoginURL: entry.String(), OpenCAS: func(ctx context.Context) (string, error) {
		return browserlogin.OpenTopsec(ctx, entry.String(), portal.Host)
	}}
	raw, err := c.opts.ChallengeHandler(ctx, ch)
	if err != nil {
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if raw == "" {
		return context.Canceled
	}
	values, err := providerCallback(raw, entry, &portal)
	if err != nil {
		return err
	}
	// DingTalk passes a code to DoAuth. WeCom first completes the web
	// callback at the gateway, which can redirect with the resulting session.
	var form url.Values
	if c.method == "dingtalk" {
		form = url.Values{"hash": {""}, "S_CODE": {c.deviceCode}}
		values.Del("state")
	}
	b, h, err := c.submitLogin(ctx, providerPath+"?"+values.Encode(), form)
	if err != nil {
		return err
	}
	cookies := (&http.Response{Header: h}).Cookies()
	if c.method == "qywechat" && h.Get("Location") != "" {
		invalid := errors.New("TopSAP 企业微信登录未返回有效的 VPN 服务器会话")
		dest, err := portal.Parse(h.Get("Location"))
		if err != nil || len(h.Values("Location")) != 1 || !samePortal(dest, &portal) || strings.Contains(h.Get("Location"), "\\") {
			return invalid
		}
		q, err := url.ParseQuery(dest.RawQuery)
		if err != nil || len(q[sessionCookie]) > 1 || q.Has("error") || strings.HasSuffix(dest.Path, "error.html") {
			return invalid
		}
		if h.Get("X-sv-ret") != "" {
			if n, e := responseStatus(b, h); e != nil || n != 0 {
				return invalid
			}
		}
		sid, err := resolveSession(cookies, q.Get(sessionCookie))
		if err != nil {
			return invalid
		}
		return c.loadSessionConfig(ctx, sid)
	}
	code, err := responseStatus(b, h)
	if err != nil {
		return err
	}
	if code != 0 {
		return &AuthError{Code: code}
	}
	return c.acceptSession(ctx, b, cookies)
}
