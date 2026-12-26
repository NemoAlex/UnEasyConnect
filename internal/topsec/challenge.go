package topsec

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"

	"uneasyconnect/internal/easyconnect"
)

func (c *Client) prompt(ctx context.Context, ae *AuthError, ch easyconnect.Challenge) (string, error) {
	if c.opts.NonInteractive || c.opts.ChallengeHandler == nil {
		return "", ae
	}
	answer, err := c.opts.ChallengeHandler(ctx, ch)
	if err != nil {
		return "", err
	}
	answer = strings.TrimSpace(answer)
	if answer == "" {
		return "", context.Canceled
	}
	return answer, ctx.Err()
}

// GetSMSAuthConfig distinguishes a RADIUS challenge from a password-triggered
// SMS by the Challenge_state cookie of this response. Keep the remaining
// gateway cookies in the original authentication jar.
func (c *Client) challengeForm(ctx context.Context, ae *AuthError, user string, body []byte, cookies []*http.Cookie) (url.Values, error) {
	ch := easyconnect.Challenge{Kind: "sms"}
	var reply struct {
		ValidTime json.Number `json:"sms_valid_time"`
	}
	var seconds int64
	if json.Unmarshal(body, &reply) == nil {
		seconds, _ = reply.ValidTime.Int64()
	}
	var state string
	for _, cookie := range cookies {
		if cookie.MaxAge < 0 || cookie.Value == "" {
			continue
		}
		switch cookie.Name {
		case "Challenge_state":
			state = cookie.Value
			ch.Kind = "radius"
		case "topsecsveee":
			if n, err := strconv.ParseInt(cookie.Value, 10, 32); err == nil {
				seconds = n
			}
		case "topsecsvfff":
			if cookie.Value == "0" {
				return nil, errors.New("TopSAP 验证码尝试次数已用完，请重新连接")
			}
		}
	}
	promptCtx := ctx
	if seconds > 0 && seconds <= 86400 {
		ch.CodeExpiresAt = time.Now().Add(time.Duration(seconds) * time.Second)
		var cancel context.CancelFunc
		promptCtx, cancel = context.WithDeadline(ctx, ch.CodeExpiresAt)
		defer cancel()
	}
	code, err := c.prompt(promptCtx, ae, ch)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if !ch.CodeExpiresAt.IsZero() && !time.Now().Before(ch.CodeExpiresAt) {
		return nil, &AuthError{Code: -40044}
	}
	if err != nil {
		return nil, err
	}
	if len(code) > 255 || strings.ContainsAny(code, ",&\"'%<>") || strings.IndexFunc(code, unicode.IsControl) >= 0 {
		return nil, errors.New("TopSAP 短信验证码或 RADIUS 口令格式无效")
	}
	// Linux/macOS MakeHTTPPacketByCodeWord. NG already encodes the username
	// in U/radius_U. Neither continuation includes the password or image code.
	u := base64.StdEncoding.EncodeToString([]byte(user))
	form := url.Values{"HASH": {""}, "AUTH_CODE": {""}}
	if ch.Kind == "radius" {
		form.Set("radius_SMS", code)
		form.Set("radius_challenge_state", state)
		form.Set("radius_U", u)
		form.Set("Base64_radius_U", "")
	} else {
		form.Set("U", u)
		form.Set("SMS", code)
		form.Set("SMS_TIME", "25")
	}
	return form, nil
}
