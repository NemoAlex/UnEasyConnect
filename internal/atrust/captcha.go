package atrust

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"image"

	"uneasyconnect/internal/atrustref/client/authchallenge"
	"uneasyconnect/internal/protocol"
)

func (c *Client) clickCaptcha(ctx context.Context, data []byte) (authchallenge.ClickCaptchaResponse, error) {
	var empty authchallenge.ClickCaptchaResponse
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	if (c.opts.NonInteractive && !c.AllowWebCaptcha) || c.opts.ChallengeHandler == nil {
		return empty, errors.New("aTrust click captcha requires interactive login")
	}
	cfg, _, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil || cfg.Width < 1 || cfg.Height < 1 || cfg.Width > 2048 || cfg.Height > 2048 {
		return empty, errors.New("invalid aTrust captcha image or dimensions")
	}
	raw, err := c.opts.ChallengeHandler(ctx, protocol.Challenge{Kind: "click-captcha", Image: data, CanSwitchCaptcha: true})
	if err != nil {
		return empty, err
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	// Both UIs return ordered [x,y] pairs in the original image's pixels.
	var pairs [][]*int
	if json.Unmarshal([]byte(raw), &pairs) != nil || len(pairs) == 0 {
		return empty, errors.New("expected a non-empty list of captcha coordinates")
	}
	response := authchallenge.ClickCaptchaResponse{Width: cfg.Width, Height: cfg.Height}
	for _, pair := range pairs {
		if len(pair) != 2 || pair[0] == nil || pair[1] == nil || !image.Pt(*pair[0], *pair[1]).In(image.Rect(0, 0, cfg.Width, cfg.Height)) {
			return empty, errors.New("invalid aTrust captcha coordinate")
		}
		response.Points = append(response.Points, authchallenge.Point{X: *pair[0], Y: *pair[1]})
	}
	return response, nil
}
