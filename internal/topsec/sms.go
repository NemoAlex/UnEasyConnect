package topsec

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/url"
)

// MakeHttpPacketForGetSim and MakeHTTPPacketBySms use both forms of the
// username. The case of the captcha and hash keys changes between steps.
func (c *Client) loginSMS(ctx context.Context, user, captcha string) error {
	base := base64.StdEncoding.EncodeToString([]byte(user))
	form := url.Values{"U": {user}, "Base64_U": {base}, "S_CODE": {c.deviceCode}}
	if captcha != "" {
		form.Set("Gid", captcha)
		form.Set("HASH", "")
	} else {
		form.Set("hash", "")
	}
	body, headers, err := c.submitLogin(ctx, "/vone/login/send_sms", form)
	if err != nil {
		return err
	}
	ret, err := responseStatus(body, headers)
	if err != nil {
		return err
	}
	if ret != 0 {
		if ret == -40016 && captcha == "" {
			c.captchaRequired = true
			c.attempted = false
		}
		return &AuthError{Code: ret}
	}
	_, code, err := c.promptCode(ctx, &AuthError{Code: -40039}, body, (&http.Response{Header: headers}).Cookies())
	if err != nil {
		return err
	}
	form = url.Values{"U": {user}, "Base64_U": {base}, "sms": {code}, "hash": {""}, "S_CODE": {c.deviceCode}}
	if captcha != "" {
		form.Set("gid", captcha)
	}
	const path = "/vone/login/sms"
	for _, endpoint := range []string{path, path + "_r"} {
		body, headers, err = c.submitLogin(ctx, endpoint, form)
		if err != nil {
			return err
		}
		ret, err = responseStatus(body, headers)
		if err != nil {
			return err
		}
		if ret == 0 {
			return c.acceptSession(ctx, body, (&http.Response{Header: headers}).Cookies())
		}
		ae := &AuthError{Code: ret}
		if ret != -40077 || endpoint != path {
			return ae
		}
		if err := c.confirmRelogin(ctx, ae, path+"_r"); err != nil {
			return err
		}
	}
	return ErrLoginUnconfirmed
}
