package auth

import (
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"uneasyconnect/internal/atrustref/client/authchallenge"
	"uneasyconnect/internal/browserlogin"
)

type providerConfigs struct {
	DingTalkQrcodeConf    json.RawMessage `json:"dingTalkQrcodeConf,omitempty"`
	GovDingTalkQrcodeConf json.RawMessage `json:"govDingTalkQrcodeConf,omitempty"`
	FeishuQrcodeConf      json.RawMessage `json:"feishuQrcodeConf,omitempty"`
	QyWechatQrcodeConf    json.RawMessage `json:"qyWechatQrcodeConf,omitempty"`
	QRTimeout             json.RawMessage `json:"thirdAuthQrcodeTimeout,omitempty"`
}

func (p providerConfigs) config(kind string) json.RawMessage {
	switch kind {
	case "auth/dingtalk":
		return p.DingTalkQrcodeConf
	case "auth/govDingtalk":
		return p.GovDingTalkQrcodeConf
	case "auth/feishu":
		return p.FeishuQrcodeConf
	case "auth/qywechat":
		return p.QyWechatQrcodeConf
	}
	return nil
}

func IsScan(kind string) bool {
	switch kind {
	case "auth/dingtalk", "auth/govDingtalk", "auth/feishu", "auth/qywechat":
		return true
	}
	return false
}

func qrTimeout(raw json.RawMessage) time.Duration {
	var n json.Number
	if json.Unmarshal(raw, &n) == nil {
		if seconds, err := n.Int64(); err == nil && seconds > 0 && seconds < 300 {
			return time.Duration(seconds) * time.Second
		}
	}
	return 0
}

var relativeOAuthEntry = regexp.MustCompile(`^/passport/v[0-9]+/public/oauth2Getcode$`)

func (i AuthInfo) AutomaticScan() bool { return i.scan.Automatic() }

func (i *AuthInfo) prepareProvider(host string, defaults providerConfigs) {
	raw, timeout := i.config(i.AuthType), qrTimeout(i.QRTimeout)
	i.providerConfigs = providerConfigs{} // Keep provider configuration out of probe JSON.
	// Only expand known gateway entries. Never resolve arbitrary references
	// (including network-path references) against the VPN.
	path, _, _ := strings.Cut(i.LoginURL, "?")
	cas := i.AuthType == "auth/cas" && path == "/passport/v1/public/casLogin"
	oauth := (i.AuthType == "auth/oauth2" || i.AuthType == "auth/httpsOauth2") && relativeOAuthEntry.MatchString(path)
	if (cas || oauth) && !strings.Contains(i.LoginURL, "#") {
		i.LoginURL = "https://" + host + i.LoginURL
	}
	if !IsScan(i.AuthType) {
		return
	}
	if timeout == 0 {
		timeout = qrTimeout(defaults.QRTimeout)
	}
	// A valid explicit URL takes precedence. Fall back as a whole object,
	// never combining fields from different instances or sessions.
	i.prepareScan(host, raw, defaults.config(i.AuthType))
	domain := ""
	if i.providerSource == "instance" || i.providerSource == "login_url" {
		domain = i.LoginDomain
	}
	i.scan = browserlogin.New(i.AuthType, i.LoginURL, domain, timeout)
}

func (i *AuthInfo) prepareScan(host string, raw, fallback json.RawMessage) {
	if i.LoginURL != "" {
		i.providerSource = "login_url"
		state, err := browserState(authchallenge.ExternalLoginOAuth2, i.LoginURL)
		switch {
		case err != nil:
			i.providerProblem = "invalid_login_url"
		case strings.TrimSpace(state) == "":
			i.providerProblem = "missing_state"
		default:
			u, _ := url.Parse(i.LoginURL)
			if q := u.Query(); q.Has("redirect_uri") {
				if len(q["redirect_uri"]) != 1 {
					i.providerProblem = "invalid_redirect"
				} else {
					i.providerProblem = i.checkRedirect(host, q.Get("redirect_uri"))
				}
			}
			if i.providerProblem == "" {
				return
			}
		}
		i.LoginURL = ""
	}
	source := "instance"
	if len(raw) == 0 || string(raw) == "null" {
		raw, source = fallback, "global"
	}
	if len(raw) == 0 || string(raw) == "null" {
		if i.providerProblem == "" {
			i.providerSource, i.providerProblem = "none", "missing_config"
		}
		return
	}
	i.providerSource = source
	i.LoginURL, i.providerProblem = i.scanURL(host, raw)
}

type scanConfig struct {
	Require                                       string `json:"require_url"`
	Redirect                                      string `json:"redirect_uri"`
	Response                                      string `json:"response_type"`
	ClientID                                      string `json:"client_id"`
	AppID, AppKey, CorpID, State, Scope, AuthType string
	SupportNewAPI                                 gatewayFlag
	AgentID, EmbedMode                            json.RawMessage
}

// Preserve numeric agent IDs without a float conversion. Some government
// deployments also use a numeric or boolean iframe switch.
func scanValue(raw json.RawMessage) string {
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	if _, err := strconv.ParseUint(string(raw), 10, 64); err == nil {
		return string(raw)
	}
	return ""
}

func (i AuthInfo) scanURL(host string, raw json.RawMessage) (string, string) {
	var p scanConfig
	if json.Unmarshal(raw, &p) != nil {
		return "", "invalid_config"
	}
	if strings.TrimSpace(p.State) == "" {
		return "", "missing_state"
	}
	// Accept an already URL-encoded absolute redirect once. Escaped path
	// separators in ordinary absolute URLs must still fail the path check.
	if strings.HasPrefix(strings.ToLower(p.Redirect), "https%3a%2f%2f") {
		var err error
		p.Redirect, err = url.PathUnescape(p.Redirect)
		if err != nil {
			return "", "invalid_redirect"
		}
	}
	if reason := i.checkRedirect(host, p.Redirect); reason != "" {
		return "", reason
	}
	newDing := i.AuthType == "auth/dingtalk" && bool(p.SupportNewAPI) && strings.TrimSpace(p.AppKey) != "" && strings.TrimSpace(p.CorpID) != ""
	if newDing {
		p.Require = browserlogin.DingTalkURL
		p.Scope = "openid corpid"
		if p.Response == "" {
			p.Response = "code"
		}
	} else if i.AuthType == "auth/qywechat" && p.Require == "" {
		p.Require = browserlogin.WeComURL
	}
	if _, err := browserState(authchallenge.ExternalLoginOAuth2, p.Require); err != nil {
		if i.AuthType == "auth/dingtalk" && bool(p.SupportNewAPI) && p.Require == "" {
			if strings.TrimSpace(p.AppKey) == "" {
				return "", "missing_appkey"
			}
			return "", "missing_corpid"
		}
		return "", "invalid_require_url"
	}
	entry, _ := url.Parse(p.Require)
	q := entry.Query()
	q.Set("state", p.State)
	q.Set("redirect_uri", p.Redirect)
	if p.Response != "" {
		q.Set("response_type", p.Response)
	}
	if p.Scope != "" {
		q.Set("scope", p.Scope)
	}
	switch i.AuthType {
	case "auth/qywechat":
		if strings.TrimSpace(p.AppID) == "" {
			return "", "missing_appid"
		}
		agent := scanValue(p.AgentID)
		if strings.TrimSpace(agent) == "" {
			if len(p.AgentID) > 0 && string(p.AgentID) != "null" && p.AgentID[0] != '"' {
				return "", "invalid_agentid"
			}
			return "", "missing_agentid"
		}
		q.Set("appid", p.AppID)
		q.Set("agentid", agent)
		if "https://"+entry.Host+entry.EscapedPath() == browserlogin.WeComURL {
			q.Set("login_type", "jssdk")
			q.Del("scope")
			q.Del("response_type")
		}
	case "auth/dingtalk":
		switch {
		case newDing:
			q.Set("client_id", p.AppKey)
			q.Set("corpId", p.CorpID)
			q.Set("prompt", "consent")
		case strings.TrimSpace(p.AppID) != "":
			q.Set("appid", p.AppID)
		case strings.TrimSpace(p.AppKey) != "":
			q.Set("client_id", p.AppKey)
		default:
			return "", "missing_appid"
		}
	case "auth/feishu":
		if strings.TrimSpace(p.AppID) == "" {
			return "", "missing_appid"
		}
		q.Set("client_id", p.AppID)
	case "auth/govDingtalk":
		if strings.TrimSpace(p.ClientID) == "" {
			return "", "missing_client_id"
		}
		mode := scanValue(p.EmbedMode)
		if string(p.EmbedMode) == "true" || string(p.EmbedMode) == "false" {
			mode = string(p.EmbedMode)
		}
		if len(p.EmbedMode) > 0 && string(p.EmbedMode) != "null" && mode == "" {
			return "", "invalid_embed_mode"
		}
		q.Set("client_id", p.ClientID)
		q.Set("authType", p.AuthType)
		q.Set("embedMode", mode)
	}
	entry.RawQuery = q.Encode()
	return entry.String(), ""
}

func (i AuthInfo) checkRedirect(host, raw string) string {
	if raw == "" {
		return "missing_redirect"
	}
	u, err := url.Parse(raw)
	if err != nil || strings.ContainsAny(raw, "#\\") {
		return "invalid_redirect"
	}
	if !sameGateway(u, host) {
		return "redirect_gateway_mismatch"
	}
	if u.EscapedPath() != "/passport/v1/"+i.AuthType {
		return "redirect_path_mismatch"
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil || len(q["sfDomain"]) > 1 || q.Has("code") || q.Has("authCode") || q.Has("error") || q.Has("state") || q.Has("loginTmpCode") || q.Has("tmp_code") {
		return "invalid_redirect"
	}
	if q.Has("sfDomain") && q.Get("sfDomain") != i.LoginDomain {
		return "redirect_domain_mismatch"
	}
	return ""
}

func (i AuthInfo) providerError() error {
	name := i.scan.Name
	switch i.providerProblem {
	case "missing_config":
		return errors.New("aTrust 未提供" + name + "登录链接或扫码配置")
	case "missing_appid":
		return errors.New(name + "扫码配置缺少 appid")
	case "missing_appkey":
		return errors.New("新版钉钉扫码配置缺少 appKey")
	case "missing_corpid":
		return errors.New("新版钉钉扫码配置缺少 corpId")
	case "missing_client_id":
		return errors.New(name + "扫码配置缺少 client_id")
	case "invalid_embed_mode":
		return errors.New(name + "扫码配置的 embedMode 无效")
	case "missing_agentid", "invalid_agentid":
		return errors.New(name + "扫码配置缺少有效的 agentid")
	case "missing_state":
		return errors.New(name + "登录缺少会话标识 state")
	case "missing_redirect", "invalid_redirect":
		return errors.New(name + "扫码配置缺少有效的 redirect_uri")
	case "redirect_gateway_mismatch":
		return errors.New(name + "回调地址与当前 HTTPS 网关或端口不一致")
	case "redirect_path_mismatch":
		return errors.New(name + "回调路径应为 /passport/v1/" + i.AuthType)
	case "redirect_domain_mismatch":
		return errors.New(name + "回调认证域与所选认证域不一致")
	case "invalid_login_url", "invalid_require_url":
		return errors.New("aTrust 未提供有效的" + name + " HTTPS 登录地址")
	default:
		return errors.New("aTrust " + name + "扫码配置格式无效")
	}
}

type ProviderLogin struct{ Kind, Domain string }

func (m ProviderLogin) AuthType() string    { return m.Kind }
func (m ProviderLogin) LoginDomain() string { return m.Domain }
func (m ProviderLogin) login(s *Session, info AuthInfo) error {
	if !IsScan(m.Kind) {
		return errors.New("未知扫码登录方式")
	}
	if err := info.ExternalLoginError(); err != nil {
		return err
	}
	return s.externalCallback(authchallenge.ExternalLoginOAuth2, info, m.Domain, "", "/passport/v1/"+m.Kind)
}
