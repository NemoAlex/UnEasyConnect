// Package browserlogin presents third-party QR login pages on loopback.
// No script supplied by a VPN server runs in the local page.
package browserlogin

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"uneasyconnect/internal/diagnostic"
)

const (
	WeComURL    = "https://open.work.weixin.qq.com/wwopen/sso/qrConnect"
	DingTalkURL = "https://login.dingtalk.com/oauth2/auth"
)

type Scan struct {
	Name                             string
	Mode                             string
	provider, frame, origin, gateway string
	entry, redirect                  *url.URL
	domain                           string
	timeout                          time.Duration
}

// New returns a manual challenge for custom sites. In particular, never
// exchange a temporary code by making a request to a gateway-supplied host.
func New(kind, entry, domain string, timeout time.Duration) *Scan {
	name := map[string]string{"auth/qywechat": "企业微信", "auth/dingtalk": "钉钉", "auth/govDingtalk": "浙政钉", "auth/feishu": "飞书"}[kind]
	if name == "" {
		return nil
	}
	s := &Scan{Name: name, Mode: "manual", provider: strings.TrimPrefix(kind, "auth/"), timeout: timeout, domain: domain}
	u, err := url.Parse(entry)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Fragment != "" {
		return s
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil || !hasFields(q, "state", "redirect_uri") || q.Has("loginTmpCode") || q.Has("tmp_code") {
		return s
	}
	dest, err := url.Parse(q.Get("redirect_uri"))
	if err != nil || dest.Scheme != "https" || dest.Hostname() == "" || dest.User != nil || dest.Fragment != "" || dest.EscapedPath() != "/passport/v1/"+kind {
		return s
	}
	s.entry, s.redirect, s.gateway = u, dest, dest.Host
	endpoint := u.Scheme + "://" + u.Host + u.EscapedPath()
	frame := *u
	switch kind {
	case "auth/qywechat":
		if endpoint != WeComURL || !hasFields(q, "appid", "agentid", "login_type") || q.Get("login_type") != "jssdk" {
			return s
		}
		s.Mode = "wecom"
	case "auth/dingtalk":
		switch endpoint {
		case DingTalkURL:
			// A gateway-supplied OAuth URL can omit the organization hint.
			if !hasFields(q, "client_id", "response_type", "scope") || q.Has("corpId") && !hasFields(q, "corpId") {
				return s
			}
			s.Mode = "ding_new"
			q.Set("iframe", "true")
			frame.RawQuery = q.Encode()
		case "https://oapi.dingtalk.com/connect/oauth2/sns_authorize":
			if !hasFields(q, "appid") {
				return s
			}
			s.Mode = "ding_legacy"
			frame = url.URL{Scheme: "https", Host: "login.dingtalk.com", Path: "/login/qrcode.htm", RawQuery: url.Values{"goto": {entry}}.Encode()}
		default:
			return s
		}
	case "auth/feishu":
		if !hasFields(q, "client_id") {
			return s
		}
		switch endpoint {
		case "https://accounts.feishu.cn/open-apis/authen/v1/authorize":
			frame.Path = "/accounts/auth_login/qr"
		case "https://passport.feishu.cn/suite/passport/oauth/authorize", "https://accounts.feishu.cn/suite/passport/oauth/authorize":
			frame.Path = "/suite/passport/sso/qr"
		default:
			return s
		}
		s.Mode = "feishu"
		frame.RawQuery = url.Values{"goto": {entry}, "sdk_version": {"1.0.3"}}.Encode()
	case "auth/govDingtalk":
		if (endpoint != "https://login.dg-work.cn/oauth2/auth.htm" && endpoint != "https://login-pro.ding.zj.gov.cn/oauth2/auth.htm") || !hasFields(q, "client_id", "embedMode") {
			return s
		}
		s.Mode = "gov"
		// The embedded page returns only the code. Keep state local.
		q.Del("state")
		frame.RawQuery = q.Encode()
	}
	s.frame, s.origin = frame.String(), "https://"+frame.Host
	return s
}

func hasFields(q url.Values, fields ...string) bool {
	for _, key := range fields {
		if len(q[key]) != 1 || strings.TrimSpace(q.Get(key)) == "" {
			return false
		}
	}
	return true
}

func (s *Scan) Automatic() bool { return s != nil && s.frame != "" }

// complete converts the iframe message into a candidate gateway URL. The
// normal callback validator still checks host, path, domain and fresh state.
func (s *Scan) complete(ctx context.Context, input string, transport http.RoundTripper) (string, error) {
	switch s.Mode {
	case "wecom", "ding_new":
		return input, nil
	case "gov":
		dest := *s.redirect
		q := dest.Query()
		q.Set("code", input)
		q.Set("state", s.entry.Query().Get("state"))
		if s.domain != "" {
			q.Set("sfDomain", s.domain)
		}
		dest.RawQuery = q.Encode()
		return dest.String(), nil
	case "ding_legacy", "feishu":
		// These are one-time intermediate codes, never gateway credentials.
		key := "loginTmpCode"
		if s.Mode == "feishu" {
			key = "tmp_code"
		}
		u := *s.entry
		q := u.Query()
		q.Set(key, input)
		u.RawQuery = q.Encode()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err == nil {
			// Use normal public TLS, no gateway cookies or headers. Capture
			// only the redirect, leaving the gateway ticket unused.
			client := http.Client{Transport: transport, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
			resp, err := client.Do(req)
			if err == nil {
				resp.Body.Close()
				diagnostic.Printf(ctx, "atrust.%s exchange_status=%d", s.provider, resp.StatusCode)
				if (resp.StatusCode == 302 || resp.StatusCode == 303) && len(resp.Header.Values("Location")) == 1 && strings.HasPrefix(resp.Header.Get("Location"), "https://") {
					return resp.Header.Get("Location"), nil
				}
			}
		}
		return "", errors.New(s.Name + "未返回 VPN 服务器回调地址，请重新登录或改用手动回调")
	}
	return "", errors.New("扫码方式无效")
}
