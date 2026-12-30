package auth

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"unicode"

	"uneasyconnect/internal/atrustref/client/authchallenge"
)

var ErrPasswordChange = errors.New("VPN 服务器要求修改密码")

type PasswordPolicy struct {
	Rename    bool
	MinLength int
	Message   string
}

type passwordPolicyData struct {
	ModifyPwdCode    json.RawMessage `json:"modifyPwdCode"`
	ModifyPwdMessage string          `json:"modifyPwdMessage"`
	PwdRulePrompt    string          `json:"pwdRulePrompt"`
	PswStrategy      json.RawMessage `json:"pswStrategy"`
}

func (d passwordPolicyData) policy() PasswordPolicy {
	// Only these two policies show an editable account field in the
	// gateway's reset form. Ignore missing or unrelated optional codes.
	var p PasswordPolicy
	switch string(d.ModifyPwdCode) {
	case "75500402", "75500404", `"75500402"`, `"75500404"`:
		p.Rename = true
	}
	var strategy struct {
		EnablePswLength struct {
			Enable gatewayFlag
			Value  json.Number
		}
	}
	if json.Unmarshal(d.PswStrategy, &strategy) == nil && strategy.EnablePswLength.Enable {
		if n, err := strategy.EnablePswLength.Value.Int64(); err == nil && n > 0 && n <= 128 {
			p.MinLength = int(n)
		}
	}
	var hints []string
	for _, hint := range []string{d.ModifyPwdMessage, d.PwdRulePrompt} {
		hint = strings.TrimSpace(strings.Map(func(r rune) rune {
			if !unicode.IsPrint(r) {
				return ' '
			}
			return r
		}, hint))
		if hint != "" && !strings.Contains(hint, "<") && len([]rune(hint)) <= 400 {
			hints = append(hints, hint)
		}
	}
	p.Message = strings.Join(hints, "\n")
	return p
}

func ValidateNewUsername(name string) error {
	if name == "" {
		return errors.New("请输入新账号名")
	}
	if len([]rune(name)) > 128 || strings.IndexFunc(name, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
		return errors.New("新账号名最多 128 个字符，不能包含控制字符")
	}
	return nil
}

func (s *Session) modifyPassword(policy PasswordPolicy) (authStep, error) {
	pc := s.passwordChange
	if pc == nil || pc.Old == "" || pc.Prompt == nil || pc.Saved == nil || s.nonInteractive {
		return authStep{}, fmt.Errorf("%w，请手动使用密码登录", ErrPasswordChange)
	}
	// Never submit a second change in the same authentication chain.
	s.passwordChange = nil
	name, next, err := pc.Prompt(policy)
	if err != nil {
		return authStep{}, fmt.Errorf("%w：%w", ErrPasswordChange, err)
	}
	if next == "" || next == pc.Old || len([]rune(next)) < policy.MinLength || s.antiReplayRand == "" {
		return authStep{}, fmt.Errorf("%w，新密码或 VPN 服务器随机数无效", ErrPasswordChange)
	}
	form := url.Values{}
	if policy.Rename {
		name = strings.TrimSpace(name)
		if err := ValidateNewUsername(name); err != nil {
			return authStep{}, fmt.Errorf("%w，%w", ErrPasswordChange, err)
		}
		form.Set("newUserName", name)
	} else {
		name = ""
	}
	oldEnc, err := s.encryptChallengeResponse(pc.Old)
	if err != nil {
		return authStep{}, err
	}
	newEnc, err := s.encryptChallengeResponse(next)
	if err != nil {
		return authStep{}, err
	}
	var r stepResponse
	form.Set("oldPassword", oldEnc)
	form.Set("newPassword", newEnc)
	err = s.passportJSON("auth/modifyPwd", nil, form, &r)
	if err != nil || r.Code == nil {
		return authStep{}, fmt.Errorf("%w，提交结果未知，请核实后手动连接", ErrPasswordChange)
	}
	if *r.Code != 0 {
		return authStep{}, fmt.Errorf("%w，修改未成功（%d）", ErrPasswordChange, *r.Code)
	}
	if name != "" {
		// Later RADIUS challenges include the fully qualified username.
		if at := strings.LastIndexByte(s.username, '@'); at >= 0 {
			s.username = name + s.username[at:]
		} else {
			s.username = name
		}
	}
	pc.Saved(name, next)
	return authStepFromData(r.Data), nil
}

func (s *Session) confirmAlert(step authStep) (authStep, error) {
	if step.PolicyID != "" && !s.nonInteractive {
		notice, err := s.policyNotice(step.PolicyID, step.ActionType)
		if err != nil {
			return authStep{}, err
		}
		step.Alert = notice
	}
	msg := strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return ' '
		}
		return r
	}, step.Alert))
	if s.nonInteractive || s.challengeHandler == nil || msg == "" || strings.EqualFold(msg, "success") || len([]rune(msg)) > 400 || strings.Contains(msg, "<") {
		return authStep{}, errors.New("需要交互确认 VPN 服务器策略，请在官方客户端查看完整告警")
	}
	r, err := s.challengeHandler.HandleCodeChallenge(authchallenge.CodeChallenge{Kind: "alert", Message: msg})
	if err != nil {
		return authStep{}, err
	}
	if r.Code != "确认" {
		return authStep{}, errors.New("未确认 VPN 服务器告警")
	}
	q := url.Values{}
	if step.TaskID != "" {
		q.Set("taskId", step.TaskID)
	}
	return s.requestStep("auth/alert", q, struct{}{})
}

func (s *Session) testDevice() (authStep, error) {
	if s.nonInteractive || s.challengeHandler == nil {
		return authStep{}, errors.New("设备验证需要交互式登录")
	}
	var r struct {
		Code *int
		Data struct {
			authStepData
			Data string
		}
	}
	if err := s.passportJSON("auth/testDevice", nil, map[string]string{"action": "getQRCode"}, &r); err != nil {
		return authStep{}, err
	}
	if r.Code == nil || *r.Code != 0 {
		return authStep{}, errors.New("获取设备验证二维码失败")
	}
	if r.Data.NextService != "auth/testDevice" && r.Data.Data == "" && (r.Data.NextService != "" || r.Data.NextServiceList != nil) {
		return authStepFromData(r.Data.authStepData), nil
	}
	_, raw, ok := strings.Cut(r.Data.Data, ",")
	if !ok {
		raw = r.Data.Data
	}
	if len(raw) > 2<<20 {
		return authStep{}, errors.New("设备二维码过大")
	}
	image, err := base64.StdEncoding.DecodeString(raw)
	if err != nil || len(image) == 0 {
		return authStep{}, errors.New("设备二维码无效")
	}
	answer, err := s.challengeHandler.HandleCodeChallenge(authchallenge.CodeChallenge{Kind: "test-device", Image: image})
	if err != nil {
		return authStep{}, err
	}
	if len(answer.Code) != 6 || strings.Trim(answer.Code, "0123456789") != "" {
		return authStep{}, errors.New("设备验证码必须为六位数字")
	}
	return s.requestStep("auth/testDevice", nil, map[string]string{"action": "verify", "code": answer.Code})
}

func (s *Session) policyNotice(id, actionType string) (string, error) {
	q := WithSharedParams(url.Values{"policyId": {id}})
	req, err := http.NewRequestWithContext(s.ctx, http.MethodGet, s.baseURL+"/controller/v1/public/policyInfo?"+q.Encode(), nil)
	if err != nil {
		return "", err
	}
	s.setAuthJSONHeaders(req)
	resp, err := s.request(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	type effect struct {
		Args struct{ NoticeContent string }
	}
	var r struct {
		Code *int
		Data struct{ PrevEffect, Effect effect }
	}
	if resp.StatusCode != 200 || json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&r) != nil || r.Code == nil || *r.Code != 0 {
		return "", errors.New("无法读取 VPN 服务器策略告警")
	}
	// When an explicit action is supplied, never confirm the other
	// phase's text. Older gateways sometimes omit the action entirely.
	switch actionType {
	case "effect":
		return r.Data.Effect.Args.NoticeContent, nil
	case "prevEffect":
		return r.Data.PrevEffect.Args.NoticeContent, nil
	case "":
	default:
		return "", errors.New("无法确定 VPN 服务器策略告警的适用阶段")
	}
	if n := r.Data.PrevEffect.Args.NoticeContent; n != "" {
		return n, nil
	}
	return r.Data.Effect.Args.NoticeContent, nil
}
