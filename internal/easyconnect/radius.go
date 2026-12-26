package easyconnect

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"unicode"
)

func radiusChallenge(f map[string]string) bool {
	return f["NextAuth"] == "6" || f["NextService"] == "auth/challenge" || f["ErrorCode"] == "20029"
}

func radiusError(f map[string]string) error {
	switch f["ErrorCode"] {
	case "20030":
		return errors.New("EasyConnect RADIUS 挑战验证失败，请重新连接")
	case "20047":
		return errors.New("EasyConnect RADIUS 挑战已超时，请重新连接")
	}
	return nil
}

func (c *Client) authenticateRadius(ctx context.Context, f map[string]string) ([]byte, error) {
	if c.nonInteractive {
		return nil, errors.New("EasyConnect 需要 RADIUS 挑战应答，请手动连接")
	}
	switch f["ErrorCode"] {
	case "", "1", "2", "20021", "20029":
	default:
		return nil, errors.New("EasyConnect 上一步认证未通过，无法进行 RADIUS 验证")
	}
	// Gateway prompts are untrusted. Keep them out of logs and window titles.
	message := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return ' '
		}
		return r
	}, f["ChallengeMsg"])
	message = strings.Join(strings.Fields(message), " ")
	if len([]rune(message)) > 256 {
		return nil, errors.New("EasyConnect RADIUS 挑战内容过长")
	}
	answer, err := c.answer(ctx, Challenge{Kind: "radius", Message: message})
	if err != nil {
		return nil, err
	}
	return c.requestRaw(ctx, http.MethodPost, "/por/login_radius.csp", url.Values{"svpn_inputradius": {answer}})
}
