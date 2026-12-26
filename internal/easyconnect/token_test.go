package easyconnect

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image/png"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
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

func TestTokenPortal(t *testing.T) {
	for _, mode := range []string{"verify", "rebind", "reject", "disabled", "legacy"} {
		t.Run(mode, func(t *testing.T) {
			f := map[string]string{"NextService": "auth/token", "NextServiceSubType": "totp", "TotpStatus": "Bind"}
			if mode == "disabled" {
				f["AllowRebind"] = "0"
			}
			if mode == "legacy" {
				delete(f, "NextServiceSubType")
			}
			c := &Client{server: "test.invalid", session: "start"}
			c.challenge = func(_ context.Context, ch Challenge) (string, error) {
				if ch.Kind == "bind-totp" && mode == "rebind" && len(ch.Image) > 0 && !ch.CanRebindTOTP {
					return "098765", nil
				}
				if ch.Kind != "totp" || ch.CanRebindTOTP != (mode != "disabled" && mode != "legacy") {
					t.Fatal("incorrect rebind option")
				}
				if mode == "verify" {
					return "123456", nil
				}
				return "/rebind", nil
			}
			posts := 0
			c.http = &http.Client{Transport: smsTransport(func(r *http.Request) (*http.Response, error) {
				posts++
				wantSID := "start"
				if posts > 1 {
					wantSID = "new"
				}
				if r.URL.Path != "/auth/token" || r.PostFormValue("twfid") != wantSID || r.Header.Get("Cookie") != "TWFID="+wantSID || len(r.PostForm) != 2 {
					t.Fatal("wrong token request")
				}
				switch {
				case mode == "verify" && r.PostFormValue("svpn_inputtoken") == "123456", mode == "rebind" && posts == 2 && r.PostFormValue("svpn_inputtoken") == "098765":
					return smsResponse("<Auth><ErrorCode>1</ErrorCode></Auth>"), nil
				case r.PostFormValue("action") == "rebind" && mode == "rebind":
					return smsResponse("<Auth><ErrorCode>2</ErrorCode><TwfID>new</TwfID>" + bindingFields + "</Auth>"), nil
				case r.PostFormValue("action") == "rebind" && mode == "reject":
					return smsResponse("<Auth><ErrorCode>20283</ErrorCode><Message>private</Message></Auth>"), nil
				}
				t.Fatal("unexpected token submission")
				return nil, nil
			})}
			want := map[string]int{"verify": 1, "rebind": 2, "reject": 1}[mode]
			_, err := c.additionalAuth(t.Context(), f, false)
			if posts != want || (err == nil) != (mode == "verify" || mode == "rebind") || (err != nil && strings.Contains(err.Error(), "private")) {
				t.Fatal(posts, err)
			}
		})
	}
}

func TestTokenNoAutomaticReplay(t *testing.T) {
	for _, mode := range []string{"repeat", "lost reply", "unavailable"} {
		t.Run(mode, func(t *testing.T) {
			var posts atomic.Int32
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				posts.Add(1)
				switch mode {
				case "repeat":
					fmt.Fprint(w, "<Auth><ErrorCode>2</ErrorCode><NextAuth>7</NextAuth></Auth>")
				case "lost reply":
					panic(http.ErrAbortHandler)
				case "unavailable":
					w.WriteHeader(503)
				}
			}))
			defer s.Close()
			c, err := New(Options{Server: s.URL, Dialer: &net.Dialer{}, Timeout: time.Second, Insecure: true, TOTPProvider: func(context.Context) (string, error) { return "012345", nil }})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.session = "start"
			_, err = c.additionalAuth(t.Context(), map[string]string{"NextAuth": "7"}, false)
			if posts.Load() != 1 || err == nil || mode != "repeat" && !errors.Is(err, ErrLoginUnconfirmed) {
				t.Fatal(posts.Load(), err)
			}
		})
	}
}
