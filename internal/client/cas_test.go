package client

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"uneasyconnect/internal/easyconnect"
)

func TestCASLogin(t *testing.T) {
	for _, tc := range []struct {
		name, callback string
		valid          bool
	}{
		{"sms", "/passport/v1/auth/cas?ticket=ST-sample&sfDomain=school", true},
		{"incorrectDomain", "/passport/v1/auth/cas?ticket=ST-sample&sfDomain=wrong", false},
		{"duplicate", "/passport/v1/auth/cas?ticket=ST-sample&ticket=another", false},
		{"wrongPath", "/passport/v1/auth/other?ticket=ST-sample", false},
		{"wrongOrigin", "https://other.example/passport/v1/auth/cas?ticket=ST-sample", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var callbacks, configs, otp atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/passport/v1/public/authConfig":
					fmt.Fprintf(w, `{"code":0,"data":{"csrfToken":"csrf","authServerInfoList":[{"authType":"auth/cas","authId":"selected","loginDomain":"school","loginUrl":"/passport/v1/public/casLogin?seq=%d"}]}}`, configs.Add(1))
				case "/passport/v1/auth/cas":
					if callbacks.Add(1) != 1 || r.URL.Query().Get("ticket") != "ST-sample" || r.Header.Get("x-csrf-token") != "csrf" {
						t.Error("unexpected CAS submission")
					}
					w.Header().Set("Location", "https://"+r.Host+"/portal/shortcut.html?data="+url.QueryEscape(`{"ticket":"portal","nextService":"auth/authCheck"}`))
					w.WriteHeader(http.StatusFound)
				case "/passport/v1/auth/authCheck":
					fmt.Fprint(w, `{"code":0,"data":{"nextService":"auth/sms"}}`)
				case "/passport/v1/public/phoneNumber":
					fmt.Fprint(w, `{"code":0,"data":{"phoneNumber":"138****5678"}}`)
				case "/passport/v1/auth/sms":
					if r.Method == "POST" && r.FormValue("code") == "012345" {
						otp.Add(1)
					}
					fmt.Fprint(w, `{"code":0}`)
				case "/passport/v1/user/onlineInfo":
					if otp.Load() != 1 {
						t.Error("missing SMS confirmation")
					}
					http.SetCookie(w, &http.Cookie{Name: "sid", Value: "verified", Path: "/"})
					fmt.Fprint(w, `{"code":0,"data":{"username":"demo"}}`)
				case "/passport/v1/user/logout":
					fmt.Fprint(w, `{"code":0}`)
				default:
					t.Error("unexpected path", r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			path := writeConfig(t, fmt.Sprintf("vpn: {protocol: atrust, server: '%s', atrust: {login_method: cas, device_id: '00112233445566778899aabbccddeeff'}}\nconnection: {tls: {verify: false}}\nnetwork: {mode: tun}\n", srv.URL))
			cfg, err := loadCommandConfig(path, "login", "", false)
			if err != nil {
				t.Fatal(err)
			}
			opened := false
			m := Manager{ChallengeUI: challengePromptFunc(func(ch easyconnect.Challenge) (string, error) {
				if ch.Kind == "sms" {
					return "012345", nil
				}
				if opened || ch.Kind != "cas" || ch.OpenCAS == nil || ch.LoginURL != srv.URL+"/passport/v1/public/casLogin?seq=2" {
					t.Fatal("wrong CAS challenge", ch.Kind, ch.LoginURL)
				}
				opened = true
				if strings.HasPrefix(tc.callback, "https://") {
					return tc.callback, nil
				}
				return srv.URL + tc.callback, nil
			})}
			cfg.session, err = m.acquire(path)
			if err != nil {
				t.Fatal(err)
			}
			err = runConfigured(t.Context(), &cfg, path, io.Discard, false, func() {})
			if !opened || (err == nil) != tc.valid || (callbacks.Load() == 1) != tc.valid || err != nil && strings.Contains(err.Error(), "ST-sample") {
				t.Fatal("CAS validation", err, callbacks.Load())
			}
		})
	}
}

func TestCASTerminal(t *testing.T) {
	for _, gui := range []bool{true, false} {
		called := false
		ch := easyconnect.Challenge{Kind: "cas", OpenCAS: func(ctx context.Context) (string, error) { called = true; return "callback", nil }}
		got, err := terminalCAS(t.Context(), ch, gui, io.Discard)
		if err != nil || called != gui || (got == "callback") != gui {
			t.Fatal(gui, called, got, err)
		}
	}
}
