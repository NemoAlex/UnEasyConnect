package auth

import (
	"fmt"
	"strings"

	"uneasyconnect/internal/atrustref/client/authchallenge"
)

func (s *Session) completeCustomToken(step authStep) (authStep, error) {
	answer, err := s.challengeHandler.HandleCodeChallenge(authchallenge.CodeChallenge{Kind: authchallenge.CodeCustomToken, Message: "请输入令牌设备上的动态口令"})
	if err != nil {
		return authStep{}, err
	}
	code := strings.TrimSpace(answer.Code)
	if code == "" {
		return authStep{}, fmt.Errorf("请输入自定义令牌码")
	}
	payload := step.tokenPayload()
	payload["code"] = code
	return s.submitTokenAt("auth/token", payload)
}

func (s *Session) completeRadius(step authStep) (authStep, error) {
	// A QR login may go through other steps before reaching this challenge.
	// Only the standalone challenge sends a username with the RADIUS token.
	if s.qrLogin && step.Service == "auth/challenge" && strings.TrimSpace(s.username) == "" {
		return authStep{}, fmt.Errorf("VPN 服务器返回的扫码账号缺失或不一致，无法继续 RADIUS 验证，请重新连接")
	}
	response, err := s.challengeHandler.HandleCodeChallenge(authchallenge.CodeChallenge{Kind: authchallenge.CodeRadius, Message: "请输入 RADIUS 口令"})
	if err != nil {
		return authStep{}, fmt.Errorf("complete RADIUS challenge: %w", err)
	}
	if _, _, err := s.authConfig(true, true); err != nil {
		return authStep{}, err
	}
	encrypted, err := s.encryptChallengeResponse(response.Code)
	if err != nil {
		return authStep{}, fmt.Errorf("encrypt RADIUS token: %w", err)
	}
	if step.Service == "auth/challenge" {
		return s.submitTokenAt("auth/challenge", map[string]any{"radiusToken": encrypted, "username": s.username})
	}
	payload := step.tokenPayload()
	payload["radiusToken"] = encrypted
	return s.submitTokenAt("auth/token", payload)
}

func (step authStep) tokenPayload() map[string]any {
	return map[string]any{"authId": step.AuthID, "taskId": step.TaskID, "skipSecondaryAuth": "0"}
}

func (s *Session) submitTokenAt(service string, payload map[string]any) (authStep, error) {
	if service != "auth/token" && service != "auth/challenge" {
		return authStep{}, fmt.Errorf("unsupported token authentication service: %s", service)
	}
	return s.requestStep(service, nil, payload)
}
