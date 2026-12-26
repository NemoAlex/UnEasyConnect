package topsec

import (
	"bytes"
	"context"
	"errors"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
)

// Captcha is an image for a human to read. Its cookie binding stays private in
// Client. Refreshing replaces that binding; only the latest image may be used.
type Captcha struct {
	Image  []byte
	Format string
}

// FetchCaptcha obtains a challenge without sending a username or password.
// Client is sequential-use only; fetch and submit must use the same instance.
func (c *Client) FetchCaptcha(ctx context.Context, caPEM []byte) (Captcha, error) {
	c.captchaFetched = false
	if c.attempted {
		return Captcha{}, errors.New("TopSAP login attempt finished; no automatic retry")
	}
	if err := c.prepareAuth(ctx, caPEM); err != nil {
		return Captcha{}, err
	}
	b, _, err := c.authRequest(ctx, c.authEndpoint, "/vone/login/gid", nil)
	if err != nil {
		return Captcha{}, err
	}
	cfg, format, err := image.DecodeConfig(bytes.NewReader(b))
	if err != nil || cfg.Width < 1 || cfg.Height < 1 || cfg.Width > 2048 || cfg.Height > 2048 {
		return Captcha{}, errors.New("invalid TopSAP captcha image")
	}
	bound := false
	loginURL := *c.authEndpoint
	loginURL.Path = "/vone/login/user_pswd"
	if c.method == "sms" {
		loginURL.Path = "/vone/login/send_sms"
	}
	for _, cookie := range c.authHTTP.Jar.Cookies(&loginURL) {
		if cookie.Name == "cgid" && cookie.Value != "" {
			bound = true
		}
	}
	if !bound {
		return Captcha{}, errors.New("TopSAP captcha binding cookie missing")
	}
	c.captchaFetched = true
	return Captcha{Image: b, Format: format}, nil
}
