package easyconnect

import (
	"bytes"
	"context"
	"encoding/base32"
	"errors"
	"image/png"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/boombuler/barcode/qr"
	"github.com/pquerna/otp/totp"
)

// Provision on the interactive display only. The secret never goes through
// a profile field, log, external command or remote image service.
func bindingQR(f map[string]string) ([]byte, error) {
	invalid := errors.New("EasyConnect 返回的动态口令绑定参数无效")
	if (f["Digits"] != "" && f["Digits"] != "6") || (f["Period"] != "" && f["Period"] != "30") || (f["Algorithm"] != "" && !strings.EqualFold(f["Algorithm"], "SHA1")) {
		return nil, errors.New("EasyConnect 仅支持绑定 SHA1、6 位、30 秒周期的动态口令")
	}
	secret := strings.ToUpper(strings.TrimRight(f["Secret"], "="))
	if len(secret) == 0 || len(secret) > 256 || len(f["User"])+len(f["issuer"]) > 512 {
		return nil, invalid
	}
	enc := base32.StdEncoding.WithPadding(base32.NoPadding)
	key, err := enc.DecodeString(secret)
	if err != nil || enc.EncodeToString(key) != secret {
		return nil, invalid
	}
	label := f["User"]
	if label == "" {
		label = "EasyConnect"
	}
	values := url.Values{"secret": {secret}, "algorithm": {"SHA1"}, "digits": {"6"}, "period": {"30"}}
	if issuer := f["issuer"]; issuer != "" {
		values.Set("issuer", issuer)
	}
	img, err := qr.Encode("otpauth://totp/"+url.PathEscape(label)+"?"+values.Encode(), qr.M, qr.Auto)
	if err != nil {
		return nil, invalid
	}
	var buf bytes.Buffer
	if png.Encode(&buf, img) != nil {
		return nil, invalid
	}
	return buf.Bytes(), nil
}

func (c *Client) tokenCode(ctx context.Context, f map[string]string) (string, error) {
	switch strings.ToLower(f["TotpStatus"]) {
	case "unbind":
		if c.nonInteractive {
			return "", errors.New("EasyConnect 需要绑定动态口令，请手动连接")
		}
		image, err := bindingQR(f)
		if err != nil {
			return "", err
		}
		code, err := c.answer(ctx, Challenge{Kind: "bind-totp", Image: image})
		if err != nil {
			return "", err
		}
		if len(code) != 6 || strings.Trim(code, "0123456789") != "" {
			return "", errors.New("请输入 6 位数字动态口令")
		}
		return code, nil
	case "", "bind":
	default:
		return "", errors.New("EasyConnect 返回了未知的动态口令绑定状态")
	}
	if c.totpProvider != nil {
		return c.totpProvider(ctx)
	}
	if c.totpSecret != "" {
		return totp.GenerateCode(c.totpSecret, time.Now())
	}
	if c.nonInteractive {
		return "", errors.New("EasyConnect 需要动态口令，请手动连接")
	}
	return c.answer(ctx, Challenge{Kind: "totp"})
}

func (c *Client) authenticateToken(ctx context.Context, f map[string]string) ([]byte, error) {
	switch f["ErrorCode"] {
	case "", "1", "2", "20021":
	default:
		return nil, errors.New("EasyConnect 上一步认证未通过，无法进行动态口令验证")
	}
	code, err := c.tokenCode(ctx, f)
	if err != nil {
		return nil, err
	}
	return c.requestRaw(ctx, http.MethodPost, "/por/login_token.csp", url.Values{"svpn_inputtoken": {code}})
}
