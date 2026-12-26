package topsec

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"uneasyconnect/internal/easyconnect"
)

const loginOK = `{"Ret":0,"user_param":{"topafasfasfassession_id":"final-session"}}`

// Exercise the real probe, cookie jar, POST encoding and session validation.
func challengeClient(t *testing.T, opts easyconnect.Options, post func(int, http.ResponseWriter, *http.Request)) (*Client, *atomic.Int32) {
	t.Helper()
	policy := strings.ReplaceAll(string(fixture(t)), `protocol:"1"`, `protocol:"0"`)
	var count atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/vone/login/auth_param":
			fmt.Fprint(w, policy)
		case "/":
			http.SetCookie(w, &http.Cookie{Name: "portal", Value: "cookie", Path: "/"})
		case "/vone/login/user_pswd", "/vone/login/user_pswd_r":
			if r.Method != "POST" || r.ParseForm() != nil || r.URL.RawQuery != "" {
				t.Error("expected form POST")
			}
			n := int(count.Add(1))
			if _, err := r.Cookie("portal"); err != nil || r.PostForm.Get("S_CODE") != "ABEiM0RVZneImaq7zN3u/w==" {
				t.Error("lost portal cookie or changed device")
			}
			if n == 1 && (r.URL.Path != "/vone/login/user_pswd" || r.PostForm.Get("U") != "YWRtaW4=" || r.PostForm.Get("P") != "cGFzcw==") {
				t.Error("unexpected initial login")
			}
			post(n, w, r)
		default:
			t.Error("unexpected path", r.URL.Path)
		}
	}))
	t.Cleanup(srv.Close)
	opts.Server, opts.Insecure, opts.Dialer, opts.Timeout = srv.URL, true, &net.Dialer{}, 2*time.Second
	c, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	if err := c.SetDeviceID("00112233445566778899aabbccddeeff"); err != nil {
		t.Fatal(err)
	}
	return c, &count
}

func TestNGChallengeForms(t *testing.T) {
	for _, tc := range []struct {
		kind, response, cookie, answer string
		fields                         url.Values
	}{
		{"sms", `{"Ret":-40039,"sms_valid_time":45}`, "topsecsveee=60", "001234",
			url.Values{"U": {"YWRtaW4="}, "SMS": {"001234"}, "SMS_TIME": {"25"}}},
		{"radius", `{"Ret":-40039}`, "Challenge_state=a+/b==", "ab+C=7",
			url.Values{"radius_U": {"YWRtaW4="}, "Base64_radius_U": {""}, "radius_challenge_state": {"a+/b=="}, "radius_SMS": {"ab+C=7"}}},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			prompts := 0
			opts := easyconnect.Options{ChallengeHandler: func(ctx context.Context, ch easyconnect.Challenge) (string, error) {
				prompts++
				if ch.Kind != tc.kind || ch.ResendSMS != nil || ch.CanRebindTOTP {
					t.Fatalf("unexpected challenge %s", ch.Kind)
				}
				if ch.Kind == "sms" {
					if deadline, ok := ctx.Deadline(); !ok || deadline != ch.CodeExpiresAt || time.Until(deadline).Round(time.Second) != 60*time.Second {
						t.Fatal("missing SMS expiry")
					}
				}
				return tc.answer, nil
			}}
			c, count := challengeClient(t, opts, func(n int, w http.ResponseWriter, r *http.Request) {
				if n == 1 {
					w.Header().Add("Set-Cookie", tc.cookie+"; Path=/vone/login/; Secure")
					w.Header().Add("Set-Cookie", "topsecsvkkk=pending; Secure")
					fmt.Fprint(w, tc.response)
					return
				}
				if k, e := r.Cookie("topsecsvkkk"); e != nil || k.Value != "pending" || r.URL.Path != "/vone/login/user_pswd" {
					t.Error("lost challenge context")
				}
				want := tc.fields
				want.Set("HASH", "")
				want.Set("AUTH_CODE", "")
				want.Set("S_CODE", "ABEiM0RVZneImaq7zN3u/w==")
				if !reflect.DeepEqual(r.PostForm, want) {
					t.Error("unexpected fields in continuation")
				}
				fmt.Fprint(w, loginOK)
			})
			err := c.Login(t.Context(), "admin", "pass", nil)
			if err != nil || prompts != 1 || count.Load() != 2 || c.session != "final-session" || string(c.loginInfo) != loginOK {
				t.Fatal("challenge was not completed exactly once", err)
			}
		})
	}
}

func TestNGCodeExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := &Client{}
		c.opts.ChallengeHandler = func(ctx context.Context, ch easyconnect.Challenge) (string, error) {
			if remaining := time.Until(ch.CodeExpiresAt); remaining != 30*time.Second {
				t.Fatal("incorrect validity period", remaining)
			}
			<-ctx.Done()
			return "late-code", nil
		}
		form, err := c.challengeForm(t.Context(), &AuthError{Code: -40039}, "admin", []byte(`{"sms_valid_time":"30"}`), nil)
		var ae *AuthError
		if form != nil || !errors.As(err, &ae) || ae.Code != -40044 {
			t.Fatal("accepted expired code", err)
		}
	})
}

func TestNGChallengeStops(t *testing.T) {
	for _, tc := range []struct {
		name, body, cookie, answer, next string
		nonInteractive                   bool
		prompts                          int
	}{
		{"empty", `{"Ret":-40039}`, "", "", "", false, 1},
		{"invalid SMS", `{"Ret":-40039}`, "", "123&456", "", false, 1},
		{"no attempts", `{"Ret":-40039}`, "topsecsvfff=0", "", "", false, 0},
		{"repeated SMS", `{"Ret":-40039}`, "", "123456", `{"Ret":-40039}`, false, 1},
		{"rejected RADIUS", `{"Ret":-40039}`, "Challenge_state=sensitive", "123456", `{"Ret":-40045}`, false, 1},
		{"late captcha", `{"Ret":-40039}`, "", "123456", `{"Ret":-40026}`, false, 1},
		{"uncertain", `{"Ret":-40039}`, "", "123456", "lost", false, 1},
		{"background SMS", `{"Ret":-40039}`, "", "", "", true, 0},
		{"background RADIUS", `{"Ret":-40039}`, "Challenge_state=sensitive", "", "", true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prompts := 0
			opts := easyconnect.Options{NonInteractive: tc.nonInteractive, ChallengeHandler: func(_ context.Context, ch easyconnect.Challenge) (string, error) {
				prompts++
				if strings.Contains(ch.Message, "sensitive") {
					t.Fatal("gateway value shown to user")
				}
				return tc.answer, nil
			}}
			c, count := challengeClient(t, opts, func(n int, w http.ResponseWriter, r *http.Request) {
				if n == 1 {
					if tc.cookie != "" {
						w.Header().Add("Set-Cookie", tc.cookie)
					}
					fmt.Fprint(w, tc.body)
				} else if tc.next == "lost" {
					http.Error(w, "sensitive", http.StatusBadGateway)
				} else {
					fmt.Fprint(w, tc.next)
				}
			})
			want := int32(1)
			if tc.next != "" {
				want++
			}
			err := c.Login(t.Context(), "admin", "pass", nil)
			if err == nil || strings.Contains(err.Error(), "sensitive") || errors.Is(err, ErrLoginUnconfirmed) != (tc.next == "lost") ||
				c.session != "" || c.loginInfo != nil || c.CaptchaPending() || prompts != tc.prompts {
				t.Fatal("unsafe challenge result", prompts, err)
			}
			if err = c.Login(t.Context(), "admin", "pass", nil); err == nil || count.Load() != want {
				t.Fatal("unexpected post count", count.Load())
			}
		})
	}
}
