package topsec

import (
	"bytes"
	"context"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"errors"
	"image/png"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/boombuler/barcode/qr"
	"github.com/pquerna/otp/totp"
	"uneasyconnect/internal/easyconnect"
)

const reloginPath = "/vone/login/user_pswd_r"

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
	state, code, err := c.promptCode(ctx, ae, body, cookies)
	if err != nil {
		return nil, err
	}
	// Linux/macOS MakeHTTPPacketByCodeWord. NG already encodes the username
	// in U/radius_U. Neither continuation includes the password or image code.
	u := base64.StdEncoding.EncodeToString([]byte(user))
	form := url.Values{"HASH": {""}, "AUTH_CODE": {""}}
	if state != "" {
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

func (c *Client) promptCode(ctx context.Context, ae *AuthError, body []byte, cookies []*http.Cookie) (string, string, error) {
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
			if c.method == "sms" {
				return "", "", errors.New("TopSAP 短信登录收到意外的 RADIUS 挑战")
			}
			state = cookie.Value
			ch.Kind = "radius"
		case "topsecsveee":
			if n, err := strconv.ParseInt(cookie.Value, 10, 32); err == nil {
				seconds = n
			}
		case "topsecsvfff":
			if cookie.Value == "0" {
				return "", "", errors.New("TopSAP 验证码尝试次数已用完，请重新连接")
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
		return "", "", ctx.Err()
	}
	if !ch.CodeExpiresAt.IsZero() && !time.Now().Before(ch.CodeExpiresAt) {
		return "", "", &AuthError{Code: -40044}
	}
	if err != nil {
		return "", "", err
	}
	if !validSMSValue(code) {
		return "", "", errors.New("TopSAP 短信验证码或 RADIUS 口令格式无效")
	}
	return state, code, nil
}

func validSMSValue(s string) bool {
	return strings.TrimSpace(s) != "" && len(s) <= 255 && !strings.ContainsAny(s, ",&\"'%<>") && strings.IndexFunc(s, unicode.IsControl) < 0
}

func (c *Client) totpForm(ctx context.Context, ae *AuthError, user, password string, body []byte) (url.Values, error) {
	var code string
	var err error
	switch {
	case ae.Code == -40190:
		// An old configured key must never answer a new enrollment.
		if c.opts.NonInteractive || c.opts.ChallengeHandler == nil {
			return nil, ae
		}
		image, qrErr := bindingQR(body)
		if qrErr != nil {
			return nil, qrErr
		}
		code, err = c.prompt(ctx, ae, easyconnect.Challenge{Kind: "bind-totp", Image: image})
	case c.opts.TOTPProvider != nil:
		code, err = c.opts.TOTPProvider(ctx)
	case c.opts.TOTPSecret != "":
		code, err = totp.GenerateCode(c.opts.TOTPSecret, time.Now())
		if err != nil {
			return nil, errors.New("TopSAP 无法生成 TOTP 动态口令")
		}
	default:
		code, err = c.prompt(ctx, ae, easyconnect.Challenge{Kind: "totp"})
	}
	if err != nil {
		return nil, err
	}
	if len(code) != 6 || strings.Trim(code, "0123456789") != "" {
		return nil, errors.New("TopSAP 需要 6 位数字动态口令")
	}
	// The NG chk_sms flag=otp branch on Linux/macOS retains U and P and
	// submits SMS without SMS_TIME. Never try a second format on rejection.
	form := passwordForm(user, password)
	form.Set("SMS", code)
	return form, nil
}

// The NG login page builds its QR locally from otp="label|Base32 secret".
// Never forward a gateway-supplied URL to a renderer or persist the key.
func bindingQR(body []byte) ([]byte, error) {
	invalid := errors.New("TopSAP 返回的 TOTP 绑定信息无效")
	var reply struct {
		OTP string `json:"otp"`
	}
	if json.Unmarshal(body, &reply) != nil {
		return nil, invalid
	}
	label, key, ok := strings.Cut(reply.OTP, "|")
	if !ok || strings.TrimSpace(label) == "" || len(label) > 512 || strings.IndexFunc(label, unicode.IsControl) >= 0 || len(key) > 256 {
		return nil, invalid
	}
	key = strings.ToUpper(key)
	encoding := base32.StdEncoding
	if !strings.Contains(key, "=") {
		encoding = encoding.WithPadding(base32.NoPadding)
	}
	raw, err := encoding.DecodeString(key)
	if err != nil || len(raw) == 0 || encoding.EncodeToString(raw) != key {
		return nil, invalid
	}
	uri := "otpauth://totp/" + url.PathEscape(label) + "?secret=" + strings.TrimRight(key, "=") + "&issuer=ngvone"
	return encodeQR(uri)
}

func encodeQR(uri string) ([]byte, error) {
	invalid := errors.New("TopSAP 无法生成登录二维码")
	img, err := qr.Encode(uri, qr.M, qr.Auto)
	if err != nil {
		return nil, invalid
	}
	var buf bytes.Buffer
	if png.Encode(&buf, img) != nil {
		return nil, invalid
	}
	return buf.Bytes(), nil
}

func (c *Client) confirmRelogin(ctx context.Context, ae *AuthError, path string) error {
	if c.opts.NonInteractive || c.opts.ChallengeHandler == nil {
		return ae
	}
	// KickTheCurrentUserOffImmediately requires the pending login identity.
	// Only proceed if a cookie will actually be sent to the relogin endpoint.
	if !c.hasLoginCookie(path, "sv_un", "topsecsvkkk") {
		return errors.New("TopSAP 缺少登录冲突凭据，未结束旧会话，请重新连接")
	}
	answer, err := c.prompt(ctx, ae, easyconnect.Challenge{
		Kind: "topsec-kick", Message: "此账号已在其他设备登录。继续登录会断开旧会话，正在使用的连接也会中断。",
	})
	if err != nil {
		return err
	}
	if answer != "确认" {
		return context.Canceled
	}
	return nil
}
