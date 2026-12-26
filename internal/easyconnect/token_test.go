package easyconnect

import (
	"bytes"
	"context"
	"image/png"
	"net/http"
	"strings"
	"testing"
)

const bindingFields = "<NextAuth>7</NextAuth><NextServiceSubType>totp</NextServiceSubType><TotpStatus>Unbind</TotpStatus><TokenInfo><User>a/b</User><Secret>JBSWY3DPEHPK3PXP</Secret><Period>30</Period><Digits>6</Digits><Algorithm>SHA1</Algorithm><issuer>ACME</issuer></TokenInfo>"

func TestTokenBinding(t *testing.T) {
	f, err := parseXML([]byte("<Auth>" + bindingFields + "</Auth>"))
	if err != nil {
		t.Fatal(err)
	}
	c := &Client{server: "test.invalid", session: "start", totpProvider: func(context.Context) (string, error) { t.Fatal("stale OTP provider"); return "", nil }}
	prompts, posts := 0, 0
	c.challenge = func(_ context.Context, ch Challenge) (string, error) {
		prompts++
		if ch.Kind != "bind-totp" || ch.Message != "" || ch.LoginURL != "" || ch.CanRebindTOTP {
			t.Fatal("unexpected challenge")
		}
		cfg, err := png.DecodeConfig(bytes.NewReader(ch.Image))
		if err != nil || cfg.Width != cfg.Height || cfg.Width > 177 {
			t.Fatal("invalid binding QR")
		}
		return "012345", nil
	}
	c.http = &http.Client{Transport: smsTransport(func(r *http.Request) (*http.Response, error) {
		posts++
		if r.URL.Path != "/por/login_token.csp" || r.PostFormValue("svpn_inputtoken") != "012345" || len(r.PostForm) != 1 {
			t.Fatal("wrong token form")
		}
		return smsResponse("<Auth><Result>1</Result></Auth>"), nil
	})}
	if _, err := c.additionalAuth(t.Context(), f, false); err != nil {
		t.Fatal(err)
	}
	c.nonInteractive = true
	if _, err := c.additionalAuth(t.Context(), f, false); err == nil {
		t.Fatal("background enrollment")
	}
	c.nonInteractive = false
	for _, k := range []string{"Secret", "Digits", "Algorithm", "Period", "TotpStatus", "ErrorCode"} {
		old := f[k]
		f[k] = "private-value"
		if _, err := c.additionalAuth(t.Context(), f, false); err == nil || strings.Contains(err.Error(), "private-value") {
			t.Fatal(k, err)
		}
		f[k] = old
	}
	if prompts != 1 || posts != 1 {
		t.Fatal(prompts, posts)
	}
}
