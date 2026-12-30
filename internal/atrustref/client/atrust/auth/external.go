package auth

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"unicode"

	"uneasyconnect/internal/atrustref/client/authchallenge"
	diag "uneasyconnect/internal/diagnostic"
)

func sameGateway(u *url.URL, host string) bool {
	if u.Scheme != "https" || u.User != nil || u.Hostname() == "" || u.Fragment != "" || strings.HasSuffix(u.Host, ":") {
		return false
	}
	authority := func(v *url.URL) string {
		port := v.Port()
		if port == "" {
			port = "443"
		}
		return net.JoinHostPort(strings.ToLower(v.Hostname()), port)
	}
	return authority(u) == authority(&url.URL{Host: host})
}

// Validate the complete callback before attaching gateway cookies and CSRF headers.
// Never log or return URLs carrying tickets or authorization codes.
func (s *Session) externalLogin(kind authchallenge.ExternalLoginKind, loginURL, domain, callback string) error {
	return s.externalCallback(kind, AuthInfo{LoginURL: loginURL}, domain, callback, "")
}
func (s *Session) externalCallback(kind authchallenge.ExternalLoginKind, info AuthInfo, domain, callback, override string) error {
	loginURL := info.LoginURL
	path, field := "/passport/v1/auth/cas", "ticket"
	if kind == authchallenge.ExternalLoginOAuth2 {
		path, field = "/passport/v1/auth/httpsOauth2", "code"
	}
	if override != "" {
		path = override
	}
	trace := func(result string) {
		diag.Printf(s.ctx, "atrust.callback method=%s result=%s", diag.Endpoint(path), result)
	}
	var state string
	if callback == "" {
		if s.nonInteractive || s.challengeHandler == nil {
			return errors.New("请在桌面版或交互式终端完成浏览器登录")
		}
		var err error
		state, err = browserState(kind, loginURL)
		if err != nil {
			return err
		}
		answer, err := s.challengeHandler.HandleExternalLogin(authchallenge.ExternalLoginChallenge{Kind: kind, LoginURL: loginURL, Scan: info.scan, Message: "请输入本次登录的完整回调地址"})
		if err != nil {
			trace(diag.Result(err))
			return err
		}
		callback = strings.TrimSpace(answer.CallbackURL)
		if callback == "" {
			trace("canceled")
			return context.Canceled
		}
	}
	u, err := url.Parse(callback)
	if err != nil || !sameGateway(u, s.baseHost) || strings.Contains(callback, "#") {
		trace("invalid_gateway")
		return errors.New("HTTPS 回调地址必须属于当前 VPN 服务器并匹配 " + path)
	}
	if u.EscapedPath() != path {
		trace("path_mismatch")
		return errors.New("HTTPS 回调地址必须属于当前 VPN 服务器并匹配 " + path)
	}
	q, err := url.ParseQuery(u.RawQuery)
	newDing := info.scan != nil && info.scan.Mode == "ding_new"
	temporary := q.Has("loginTmpCode") || q.Has("tmp_code")
	if newDing {
		// DTFrameLogin expects authCode. Keep code-only callbacks compatible,
		// and forward both fields unchanged when the provider supplies both.
		if q.Has("authCode") {
			field = "authCode"
		}
		same := len(q["code"]) == 1 && len(q["authCode"]) == 1 && q.Get("code") == q.Get("authCode")
		diag.Printf(s.ctx, "atrust.dingtalk callback_fields code_count=%d auth_code_count=%d codes_equal=%t code_blank=%t auth_code_blank=%t state_count=%d domain_count=%d api_flag_count=%d temporary=%t malformed=%t",
			len(q["code"]), len(q["authCode"]), same,
			q.Has("code") && strings.TrimSpace(q.Get("code")) == "", q.Has("authCode") && strings.TrimSpace(q.Get("authCode")) == "",
			len(q["state"]), len(q["sfDomain"]), len(q["supportNewAPI"]), temporary, err != nil)
	}
	if q.Has("error") {
		trace("provider_error")
		return errors.New("第三方登录未获授权，请重新登录")
	}
	if err != nil || temporary || (!newDing && q.Has("authCode")) || (newDing && len(q["code"]) > 1) ||
		len(q[field]) != 1 || strings.TrimSpace(q.Get(field)) == "" || len(q["sfDomain"]) > 1 || len(q["state"]) > 1 {
		trace("invalid_parameters")
		return errors.New("登录已取消或回调参数无效，请重新登录")
	}
	if q.Has("sfDomain") && q.Get("sfDomain") != domain {
		trace("domain_mismatch")
		return errors.New("回调认证域与所选认证域不一致")
	}
	if state != "" && q.Get("state") != state {
		trace("state_mismatch")
		return errors.New("OAuth2 回调与本次登录不匹配")
	}
	if newDing {
		if q.Has("supportNewAPI") && (len(q["supportNewAPI"]) != 1 || q.Get("supportNewAPI") != "1") {
			trace("invalid_api_flag")
			return errors.New("新版钉钉回调参数无效")
		}
		if !q.Has("supportNewAPI") {
			u.RawQuery += "&supportNewAPI=1"
		}
	}
	// Rebuild the destination from the configured gateway, including its port.
	req, err := http.NewRequest(http.MethodGet, s.baseURL+path+"?"+u.RawQuery, nil)
	if err != nil {
		trace("invalid_request")
		return errors.New("回调地址无效")
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("x-csrf-token", s.csrfToken)
	req.Header.Set("x-sdp-traceid", s.randSdpId())
	client := *s.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := s.requestWithClient(&client, req)
	if err != nil {
		trace(diag.Result(err))
		if s.ctx.Err() != nil {
			return s.ctx.Err()
		}
		return errors.New("无法确认浏览器登录结果，请重新连接")
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		trace("rejected")
		return fmt.Errorf("aTrust 未接受回调，授权可能已过期（HTTP %d），请重新登录", resp.StatusCode)
	}
	step, err := parsePortalStep(resp.Header.Get("Location"), s.baseHost, IsScan(info.AuthType))
	if err != nil {
		trace("invalid_portal_result")
		return errors.New("aTrust 未返回有效的登录票据，请重新登录")
	}
	trace("accepted")
	s.nextStep = step
	_, _, err = s.authConfig(true, false)
	return err
}

// BrowserLogin entries carry per-instance URLs and session state.
func BrowserLogin(kind string) bool {
	return IsScan(kind) || kind == "auth/cas" || kind == "auth/oauth2" || kind == "auth/httpsOauth2"
}

// ExternalLoginError lets a probe report unusable login entries without revealing their URLs.
func (info AuthInfo) ExternalLoginError() error {
	if info.providerProblem != "" {
		return info.providerError()
	}
	if !BrowserLogin(info.AuthType) {
		return nil
	}
	kind := authchallenge.ExternalLoginOAuth2
	if info.AuthType == "auth/cas" {
		kind = authchallenge.ExternalLoginCAS
	}
	state, err := browserState(kind, info.LoginURL)
	if err == nil && IsScan(info.AuthType) && strings.TrimSpace(state) == "" {
		return errors.New("第三方登录缺少有效会话标识")
	}
	return err
}

func browserState(kind authchallenge.ExternalLoginKind, loginURL string) (string, error) {
	login, err := url.Parse(loginURL)
	if err != nil || login.Scheme != "https" || login.Hostname() == "" || login.User != nil || strings.Contains(loginURL, "\\") || strings.IndexFunc(loginURL, func(r rune) bool { return !unicode.IsPrint(r) || unicode.IsSpace(r) }) >= 0 {
		return "", errors.New("aTrust 未提供有效的 HTTPS 登录地址")
	}
	if kind == authchallenge.ExternalLoginOAuth2 {
		params, err := url.ParseQuery(login.RawQuery)
		if err != nil || len(params["state"]) > 1 {
			return "", errors.New("aTrust OAuth2 登录地址无效")
		}
		return params.Get("state"), nil
	}
	return "", nil
}
