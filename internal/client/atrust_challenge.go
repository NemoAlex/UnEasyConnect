package client

import (
	"context"
	"errors"

	"uneasyconnect/internal/atrustref/client/authchallenge"
	"uneasyconnect/internal/easyconnect"
)

// ClickPoint is one click on a graphical captcha, in source image pixels.
type ClickPoint struct {
	X int
	Y int
}

// ClickCaptchaResult is the answer to a click captcha challenge.
type ClickCaptchaResult struct {
	Points []ClickPoint
	Width  int
	Height int
}

// ClickChallengeUI is implemented by interfaces that can render a click
// captcha image and collect the user's clicks.
type ClickChallengeUI interface {
	PromptClickCaptcha(context.Context, string, []byte) (ClickCaptchaResult, error)
}

// atrustChallenge adapts aTrust's authentication challenges to the active UI.
type atrustChallenge struct {
	cfg *Config
	ctx context.Context
}

// atrustChallenge returns the handler used for aTrust logins. Desktop sessions
// answer challenges through ChallengeUI; command-line sessions use the shared
// interactive CLI handler (browser click page for captchas, stdin for codes).
func (cfg *Config) atrustChallenge(ctx context.Context) authchallenge.Handler {
	if cfg.session != nil && cfg.session.manager.ChallengeUI != nil {
		return &atrustChallenge{cfg: cfg, ctx: ctx}
	}
	return authchallenge.NewCLIHandler(authchallenge.CLIOptions{})
}

func (h *atrustChallenge) HandleCodeChallenge(ch authchallenge.CodeChallenge) (authchallenge.CodeResponse, error) {
	switch ch.Kind {
	case authchallenge.CodeSMS, authchallenge.CodeTOTP:
	default:
		return authchallenge.CodeResponse{}, errors.New("不支持的认证方式")
	}
	answer, err := h.cfg.challenge(h.ctx, easyconnect.Challenge{Kind: string(ch.Kind)})
	if err != nil {
		return authchallenge.CodeResponse{}, err
	}
	return authchallenge.CodeResponse{Code: answer}, nil
}

func (h *atrustChallenge) HandleTextCaptcha(ch authchallenge.TextCaptchaChallenge) (authchallenge.TextCaptchaResponse, error) {
	answer, err := h.cfg.challenge(h.ctx, easyconnect.Challenge{Kind: "captcha", Image: ch.Image})
	if err != nil {
		return authchallenge.TextCaptchaResponse{}, err
	}
	return authchallenge.TextCaptchaResponse{Code: answer}, nil
}

func (h *atrustChallenge) HandleClickCaptcha(ch authchallenge.ClickCaptchaChallenge) (authchallenge.ClickCaptchaResponse, error) {
	ui, ok := h.cfg.session.manager.ChallengeUI.(ClickChallengeUI)
	if !ok {
		return authchallenge.ClickCaptchaResponse{}, errors.New("当前界面不支持图形点选验证码")
	}
	result, err := ui.PromptClickCaptcha(h.ctx, h.cfg.profilePath, ch.Image)
	if err != nil {
		return authchallenge.ClickCaptchaResponse{}, err
	}
	points := make([]authchallenge.Point, 0, len(result.Points))
	for _, p := range result.Points {
		points = append(points, authchallenge.Point{X: p.X, Y: p.Y})
	}
	return authchallenge.ClickCaptchaResponse{Points: points, Width: result.Width, Height: result.Height}, nil
}

func (h *atrustChallenge) HandleExternalLogin(authchallenge.ExternalLoginChallenge) (authchallenge.ExternalLoginResponse, error) {
	return authchallenge.ExternalLoginResponse{}, errors.New("不支持外部登录认证")
}
