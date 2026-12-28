package client

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"uneasyconnect/internal/easyconnect"
)

func TestEasyConnectPasswordRetryBoundary(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []string{"preauth unavailable", "password dial failed", "lost response", "truncated response", "gateway timeout"} {
		t.Run(scenario, func(t *testing.T) {
			var posts atomic.Int32
			gateway := httptest.NewUnstartedServer(nil)
			gateway.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/por/login_auth.csp":
					if scenario == "preauth unavailable" {
						w.WriteHeader(http.StatusServiceUnavailable)
						return
					}
					if scenario == "password dial failed" {
						// Force a fresh connection for the POST, then refuse it.
						w.Header().Set("Connection", "close")
						gateway.Listener.Close()
					}
					fmt.Fprintf(w, "<Auth><TwfID>test-session-123</TwfID><RSA_ENCRYPT_KEY>%x</RSA_ENCRYPT_KEY></Auth>", key.N)
				case "/por/login_psw.csp":
					if r.FormValue("svpn_password") == "" {
						t.Error("expected password submission")
					}
					if posts.Add(1) > 1 {
						t.Error("repeated a password submission with unknown outcome")
						w.WriteHeader(http.StatusForbidden)
						return
					}
					switch scenario {
					case "lost response":
						panic(http.ErrAbortHandler)
					case "truncated response":
						w.Header().Set("Content-Length", "100")
						fmt.Fprint(w, "<Auth>")
					case "gateway timeout":
						w.WriteHeader(http.StatusGatewayTimeout)
					}
				default:
					t.Error("unexpected request", r.URL.Path)
				}
			})
			gateway.StartTLS()
			defer gateway.Close()
			path := writeConfig(t, fmt.Sprintf("vpn: {protocol: easyconnect, server: '%s', username: demo, password: secret}\nconnection: {tls: {verify: false}}\nnetwork: {mode: socks, socks_listen: '127.0.0.1:0'}\n", gateway.URL))
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			if scenario == "lost response" {
				// Exercise the initial interactive attempt with default reconnect.
				err := Run(ctx, []string{"-config", path}, io.Discard)
				if posts.Load() != 1 || !errors.Is(err, easyconnect.ErrLoginUnconfirmed) || retrySession(err) {
					t.Fatalf("unexpected initial login result: posts=%d err=%v", posts.Load(), err)
				}
				return
			}
			cfg, err := loadConfig(path)
			if err != nil {
				t.Fatal(err)
			}
			err = runConfigured(ctx, &cfg, path, io.Discard, true, func() {})
			if scenario == "preauth unavailable" || scenario == "password dial failed" {
				if posts.Load() != 0 || !retrySession(err) || errors.Is(err, easyconnect.ErrLoginUnconfirmed) {
					t.Fatalf("expected retry before submission: posts=%d err=%v", posts.Load(), err)
				}
			} else if posts.Load() != 1 || !errors.Is(err, easyconnect.ErrLoginUnconfirmed) || retrySession(err) {
				t.Fatalf("unexpected background login result: posts=%d err=%v", posts.Load(), err)
			}
		})
	}
}

func TestReauthenticationUsesFreshHTTPSState(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	for _, next := range []string{"success", "rejected", "sms", "captcha", "hid", "hid_rejected"} {
		t.Run(next, func(t *testing.T) {
			var preauth, posts, sms, submitHID atomic.Int32
			gateway := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/por/login_auth.csp":
					n := preauth.Add(1)
					if _, err := r.Cookie("TWFID"); err == nil {
						t.Error("re-login reused old session cookie")
					}
					captcha := "0"
					if n == 2 && next == "captcha" {
						captcha = "1"
					}
					fmt.Fprintf(w, "<Auth><TwfID>session-%d</TwfID><RSA_ENCRYPT_KEY>%x</RSA_ENCRYPT_KEY><RndImg>%s</RndImg></Auth>", n, key.N, captcha)
				case "/por/login_psw.csp":
					n := posts.Add(1)
					cookie, err := r.Cookie("TWFID")
					if err != nil || cookie.Value != fmt.Sprintf("session-%d", n) {
						t.Error("wrong preauth cookie")
					}
					if n == 2 && next == "rejected" {
						fmt.Fprint(w, "<Auth><Result>0</Result></Auth>")
						return
					}
					if n == 2 && next == "sms" {
						fmt.Fprint(w, "<Auth><NextAuth>2</NextAuth></Auth>")
						return
					}
					if n == 2 && (next == "hid" || next == "hid_rejected") {
						fmt.Fprint(w, "<Auth><Result>2</Result><NextAuth>4</NextAuth><NextService>auth/hid</NextService></Auth>")
						return
					}
					fmt.Fprint(w, "<Auth><Result>1</Result><NextAuth>-1</NextAuth></Auth>")
				case "/por/hardid.csp":
					fmt.Fprint(w, "<Auth><ErrorCode>1</ErrorCode><Result>2</Result></Auth>")
				case "/por/login_hid.csp":
					if next == "hid_rejected" {
						fmt.Fprint(w, "<Auth><ErrorCode>20046</ErrorCode></Auth>")
						return
					}
					fmt.Fprint(w, "<Auth><ErrorCode>1</ErrorCode><Result>1</Result><TwfID>session-hid-ok</TwfID></Auth>")
				case "/por/submithid.csp":
					submitHID.Add(1)
					t.Error("automatic recovery submitted HID enrollment")
				case "/por/login_sms.csp":
					sms.Add(1)
					t.Error("automatic recovery sent SMS")
				default:
					t.Error("unexpected request", r.URL.Path)
				}
			}))
			defer gateway.Close()
			cfg := &Config{connectionState: connectionState{Username: "test", Password: "secret"},
				Protocol: "easyconnect", Mode: "login", Outbound: "direct", Server: gateway.URL,
				Timeout: "1s", Insecure: true,
				EasyConnectHID: &easyconnect.DeviceIdentity{
					HID:      strings.Repeat("A", 32),
					AllHID:   strings.Repeat("A", 96),
					MAC:      "12-34-56-78-9a-bc",
					HostName: "dGVzdA==",
				}}
			attempts := 0
			err = superviseSessions(context.Background(), true, io.Discard, func(ctx context.Context, reconnecting bool, ready func()) error {
				attempts++
				if attempts > 2 {
					t.Fatal("authentication denial or MFA retried")
				}
				err := runConfigured(ctx, cfg, "", io.Discard, reconnecting, ready)
				if err == nil && attempts == 1 {
					return easyconnect.ErrSessionExpired
				}
				return err
			}, func(context.Context, time.Duration) error { return nil }, time.Now)
			wantOK := next == "success" || next == "hid"
			if attempts != 2 || preauth.Load() != 2 || sms.Load() != 0 || submitHID.Load() != 0 || (err == nil) != wantOK {
				t.Fatalf("attempts=%d preauth=%d sms=%d submitHID=%d err=%v", attempts, preauth.Load(), sms.Load(), submitHID.Load(), err)
			}
			if next == "hid_rejected" && !strings.Contains(err.Error(), "硬件特征码") {
				t.Fatalf("missing device authentication guidance: %v", err)
			}
		})
	}
}

func TestCancelDuringReauthentication(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var requests atomic.Int32
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests.Add(1); cancel(); <-r.Context().Done() }))
	defer gateway.Close()
	cfg := &Config{connectionState: connectionState{Username: "test", Password: "secret"}, Protocol: "easyconnect", Mode: "login", Outbound: "direct", Server: gateway.URL, Timeout: "5s", Insecure: true}
	err := runReconnect(ctx, true, io.Discard, func(ctx context.Context, _ bool, ready func()) error {
		return runConfigured(ctx, cfg, "", io.Discard, true, ready)
	})
	if err != nil || requests.Load() != 1 {
		t.Fatalf("%v %d", err, requests.Load())
	}
}

func TestChallengeCancellationIsTerminal(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := authenticationChallenge(ctx, easyconnect.Challenge{Kind: "totp"})
	if err == nil || retrySession(err) || !strings.Contains(err.Error(), "canceled") {
		t.Fatal(err)
	}
}

func TestCLIRegistersHIDWithoutPrompt(t *testing.T) {
	testCLIEnrollment(t, false)
}

func TestEnrollmentRetryStopsOuterReconnect(t *testing.T) {
	testCLIEnrollment(t, true)
}

func testCLIEnrollment(t *testing.T, rejectSession bool) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	var submissions, passwords atomic.Int32
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/por/login_auth.csp":
			fmt.Fprintf(w, "<Auth><TwfID>initial</TwfID><RSA_ENCRYPT_KEY>%x</RSA_ENCRYPT_KEY></Auth>", key.N)
		case "/por/login_psw.csp":
			if passwords.Add(1) == 2 {
				fmt.Fprint(w, "<Auth><Result>1</Result><TwfID>test-session-456</TwfID></Auth>")
				return
			}
			fmt.Fprint(w, "<Auth><TwfID>s1</TwfID><NextAuth>4</NextAuth></Auth>")
		case "/por/hardid.csp":
			fmt.Fprint(w, "<Auth><Result>2</Result><TwfID>s2</TwfID></Auth>")
		case "/por/login_hid.csp":
			fmt.Fprint(w, "<Auth><ErrorCode>20046</ErrorCode><TwfID>s3</TwfID></Auth>")
		case "/por/submithid.csp":
			submissions.Add(1)
			if rejectSession {
				fmt.Fprint(w, "<Auth><ErrorCode>1</ErrorCode><Result>9</Result><TwfID>test-session-123</TwfID></Auth>")
			} else {
				fmt.Fprint(w, "<Auth><ErrorCode>20200</ErrorCode></Auth>")
			}
		case "/por/conf.csp", "/por/rclist.csp":
			if r.Header.Get("Cookie") == "TWFID=test-session-123" {
				w.WriteHeader(http.StatusUnauthorized)
			} else {
				// An ordinary session would be retried for 503.
				w.WriteHeader(http.StatusServiceUnavailable)
			}
		default:
			t.Error("unexpected request", r.URL.Path)
		}
	}))
	defer gateway.Close()
	path := writeConfig(t, fmt.Sprintf(`vpn:
  protocol: easyconnect
  server: %s
  username: demo
  password: secret
  easyconnect:
    hid: {id: "%s", mac: "02:00:00:00:00:01", hostname: demo}
connection: {reconnect: true, tls: {verify: false}}
network: {mode: socks, socks_listen: "127.0.0.1:0"}
`, gateway.URL, strings.Repeat("A", 32)))
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	err = Run(ctx, []string{"-config", path}, io.Discard)
	if rejectSession {
		if passwords.Load() != 2 || submissions.Load() != 1 || err == nil || !strings.Contains(err.Error(), "503") || retrySession(err) {
			t.Fatalf("passwords=%d submissions=%d err=%v", passwords.Load(), submissions.Load(), err)
		}
		return
	}
	if submissions.Load() != 1 || err == nil || !strings.Contains(err.Error(), "等待管理员审批") {
		t.Fatalf("submissions=%d err=%v", submissions.Load(), err)
	}
}
