package topsec

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"
)

const sessionCookie = "topafasfasfassession_id"

type sessionReply struct {
	Session   string `json:"topafasfasfassession_id"`
	UserParam struct {
		Session  string `json:"topafasfasfassession_id"`
		Version  string `json:"vpn_version"`
		SM       string `json:"sm_priority"`
		Compress string `json:"compress"`
	} `json:"user_param"`
	Net json.RawMessage `json:"net_param"`
}

func responseSession(b []byte, cookies []*http.Cookie) (string, error) {
	var r sessionReply
	if len(b) > 0 && json.Valid(b) && json.Unmarshal(b, &r) != nil {
		return "", errors.New("TopSAP 登录响应格式无效")
	}
	return resolveSession(cookies, r.Session, r.UserParam.Session)
}

func resolveSession(cookies []*http.Cookie, candidates ...string) (string, error) {
	var session string
	for _, cookie := range cookies {
		if cookie.Name != sessionCookie || cookie.MaxAge < 0 {
			continue
		}
		if cookie.MaxAge == 0 && !cookie.Expires.IsZero() && !cookie.Expires.After(time.Now()) {
			continue
		}
		candidates = append(candidates, cookie.Value)
	}
	for _, s := range candidates {
		if s == "" {
			continue
		}
		if session != "" && session != s {
			return "", errors.New("conflicting TopSAP session identifiers")
		}
		session = s
	}
	if !validToken(session) || len(session) > 256 {
		return "", errors.New("TopSAP did not return a valid authenticated session")
	}
	return session, nil
}

func validToken(s string) bool {
	return s != "" && len(s) <= 512 && strings.IndexFunc(s, unicode.IsControl) < 0 && !strings.ContainsAny(s, " ;\"\\")
}

func (c *Client) hasLoginCookie(path string, names ...string) bool {
	u := *c.authEndpoint
	u.Path = path
	for _, cookie := range c.authHTTP.Jar.Cookies(&u) {
		for _, name := range names {
			if cookie.Name == name && cookie.Value != "" {
				return true
			}
		}
	}
	return false
}

// DoQuickLogin uses get_config_info TYPE=all after obtaining a session
// identifier. The tunnel needs the authenticated NG policy, VIP and ACL.
func (c *Client) loadSessionConfig(ctx context.Context, session string) error {
	if !validToken(session) || len(session) > 256 {
		return errors.New("TopSAP 未返回有效的登录会话")
	}
	// A confirmed login may still fail while fetching the configuration.
	// Keep the ID for explicit logout without exposing an incomplete tunnel.
	c.pendingSession = session
	c.authHTTP.Jar.SetCookies(c.authEndpoint, []*http.Cookie{{Name: sessionCookie, Value: session, Path: "/", Secure: true}})
	b, h, err := c.authRequestWithHeaders(ctx, c.authEndpoint, "/vone/login/get_config_info", url.Values{"HASH": {""}, "TYPE": {"all"}})
	if err != nil {
		return err
	}
	ret, err := responseStatus(b, h)
	if err != nil {
		return err
	}
	if ret != 0 {
		return &AuthError{Code: ret}
	}
	var config sessionReply
	if json.Unmarshal(b, &config) != nil || !config.hasTunnelConfig() {
		return errors.New("TopSAP 返回的会话配置无效")
	}
	if _, err := resolveSession((&http.Response{Header: h}).Cookies(), session, config.Session, config.UserParam.Session); err != nil {
		return err
	}
	if _, err := parseNetworkConfig(b); err != nil {
		return err
	}
	c.session, c.loginInfo = session, b
	c.pendingSession = ""
	return nil
}

func (r sessionReply) hasTunnelConfig() bool {
	return r.UserParam.Version == "ngvone" && r.UserParam.SM != "" && r.UserParam.Compress != "" && len(r.Net) > 0 && string(r.Net) != "null"
}

// Some login methods return an NG configuration directly. Others issue
// only the session, which needs a separate authenticated config request.
func (c *Client) acceptSession(ctx context.Context, b []byte, cookies []*http.Cookie) error {
	var r sessionReply
	if len(b) > 0 && json.Valid(b) && json.Unmarshal(b, &r) != nil {
		return errors.New("TopSAP 登录响应格式无效")
	}
	session, err := resolveSession(cookies, r.Session, r.UserParam.Session)
	if err != nil {
		return err
	}
	c.pendingSession = session
	if r.UserParam.Version != "" && r.UserParam.Version != "ngvone" {
		return errors.New("TopSAP 仅支持 NG 型 VPN 服务器")
	}
	if !r.hasTunnelConfig() {
		return c.loadSessionConfig(ctx, session)
	}
	if _, err := parseNetworkConfig(b); err != nil {
		return err
	}
	c.session, c.loginInfo = session, b
	c.pendingSession = ""
	return nil
}
