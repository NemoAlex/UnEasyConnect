package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/png"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"uneasyconnect/internal/easyconnect"
)

type challengePromptFunc func(easyconnect.Challenge) (string, error)

func (p challengePromptFunc) PromptChallenge(_ context.Context, _ string, ch easyconnect.Challenge) (string, error) {
	return p(ch)
}

func TestATrustInteractiveLogin(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, step, kind string }{
		{"sms", `"nextService":"auth/sms"`, "sms"},
		{"smsID", `"nextService":"auth/sendSms","nextServiceList":[{"authType":"auth/sms","authId":"phone"}]`, "sms"},
		{"custom", `"nextService":"auth/customSms"`, "sms"},
		{"radius", `"nextService":"auth/token"`, "radius"},
		{"customToken", `"nextService":"auth/token","subtype":"https","authId":"custom","taskId":"task"`, "custom-token"},
		{"alias", `"nextService":"auth/token","subtype":"radiusToken","taskId":"t","authId":"r"`, "radius"},
		{"choose", `"nextService":"auth/sms","taskId":"t","nextServiceList":[{"authType":"auth/sms","authId":"s"},{"authType":"auth/token","subType":"radiusToken","authId":"r"}]`, "radius"},
		{"encrypted", `"nextService":"auth/challenge"`, "radius"},
		{"unbind", `"nextService":"auth/bindAuthDevice"`, "device"},
		{"cancel", `"nextService":"auth/bindAuthDevice"`, "device"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var sent, verified atomic.Bool
			const device = "00112233445566778899aabbccddeeff"
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				var body map[string]any
				if r.Method == "POST" && strings.Contains(r.Header.Get("Content-Type"), "application/json") {
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
						t.Error(err)
					}
				}
				switch r.URL.Path {
				case "/passport/v1/public/authConfig":
					fmt.Fprintf(w, `{"code":0,"data":{"pubKey":"%x","pubKeyExp":"65537","antiReplayRand":"refreshed","authServerInfoList":[{"authType":"auth/psw","loginDomain":"a"},{"authType":"auth/cas"},{"authType":"auth/psw","loginDomain":"b","authName":"Office"}]}}`, key.N)
					return
				case "/passport/v1/auth/psw":
					if body["username"] != "demo@b" {
						t.Error("incorrect domain")
					}
					fmt.Fprintf(w, `{"code":0,"data":{"env":{"need":true},"ticket":"ticket","antiReplayRand":"fresh",%s}}`, tc.step)
					return
				case "/controller/v1/public/reportEnv":
					if body["deviceId"] != device {
						t.Error("incorrect device")
					}
				case "/passport/v1/public/phoneNumber":
					fmt.Fprint(w, `{"code":0,"data":{"phoneNumber":"138****5678"}}`)
					return
				case "/passport/v1/auth/sms":
					if r.Method == "GET" {
						if sent.Swap(true) {
							t.Error("SMS resent during reconnect")
						}
						if (r.URL.Query().Get("authId") == "phone") != (tc.name == "smsID") {
							t.Error("wrong SMS mode")
						}
					} else if tc.name == "smsID" {
						verified.Store(sent.Load() && body["authId"] == "phone" && body["code"] == "012345")
					} else {
						verified.Store(sent.Load() && r.FormValue("code") == "012345")
					}
				case "/passport/v1/auth/customSms":
					if r.URL.Query().Get("action") == "checkcustomcode" {
						verified.Store(sent.Load() && body["customCode"] == "012345")
					} else {
						if sent.Swap(true) {
							t.Error("SMS resent during reconnect")
						}
					}
				case "/passport/v1/auth/token", "/passport/v1/auth/challenge":
					if tc.name == "customToken" {
						verified.Store(body["code"] == "012345" && body["taskId"] == "task" && body["authId"] == "custom" && body["skipSecondaryAuth"] == "0" && body["radiusToken"] == nil)
						break
					}
					if (tc.name == "encrypted") != strings.HasSuffix(r.URL.Path, "/challenge") {
						t.Error("wrong RADIUS endpoint")
					}
					if tc.name == "alias" || tc.name == "choose" {
						if body["authId"] != "r" || body["taskId"] != "t" || sent.Load() {
							t.Error("wrong secondary context")
						}
					}
					token, _ := body["radiusToken"].(string)
					raw, err := hex.DecodeString(token)
					if err != nil {
						t.Error(err)
						return
					}
					msg, err := rsa.DecryptPKCS1v15(nil, key, raw)
					verified.Store(err == nil && string(msg) == "012345_refreshed")
				case "/passport/v1/auth/bindAuthDevice":
					if body["unbindList"] == "[]" {
						fmt.Fprint(w, `{"code":0,"data":{"bindStatus":1,"curBindNum":3,"bindNumLimit":2,"trustedDeviceList":[{"id":"first"},{"id":"second"},{"id":"third"}]}}`)
						return
					}
					if tc.name == "cancel" || verified.Load() {
						t.Error("unexpected device removal")
					}
					verified.Store(body["unbindList"] == `["first","third"]`)
				case "/passport/v1/user/logout":
					fmt.Fprint(w, `{"code":0}`)
					return
				case "/passport/v1/user/onlineInfo":
					http.SetCookie(w, &http.Cookie{Name: "sid", Value: "verified", Path: "/"})
					if !verified.Load() {
						t.Error("verification not completed")
					}
					fmt.Fprint(w, `{"code":0,"data":{"username":"demo"}}`)
					return
				default:
					t.Errorf("unexpected request %s", r.URL.Path)
				}
				fmt.Fprint(w, `{"code":0}`)
			}))
			defer srv.Close()
			path := writeConfig(t, fmt.Sprintf("vpn: {protocol: atrust, server: '%s', username: demo, password: secret, atrust: {device_id: '%s'}}\nconnection: {tls: {verify: false}}\nnetwork: {mode: tun}\n", srv.URL, device))
			cfg, err := loadCommandConfig(path, "login", "", false)
			if err != nil {
				t.Fatal(err)
			}
			prompts := 0
			m := Manager{ChallengeUI: challengePromptFunc(func(ch easyconnect.Challenge) (string, error) {
				prompts++
				if prompts == 1 {
					if ch.Kind != "domain" || len(ch.Choices) != 2 || ch.Choices[1] != "Office (b)" {
						t.Fatal("domain choices")
					}
					return "2", nil
				}
				if tc.name == "choose" && prompts == 2 {
					if ch.Kind != "secondary" || len(ch.Choices) != 2 || ch.Required != 1 {
						t.Fatal(ch.Kind)
					}
					return "2", nil
				}
				if (tc.name == "sms" || tc.name == "smsID") && ch.Recipient != "****5678" {
					t.Fatal("missing masked recipient")
				}
				if ch.Kind != tc.kind {
					t.Fatal("wrong challenge", ch.Kind)
				}
				if ch.Kind == "device" {
					if ch.Required != 2 || len(ch.Choices) != 3 {
						t.Fatal("wrong quota")
					}
					if tc.name == "cancel" {
						return "", context.Canceled
					}
					return "1,3", nil
				}
				return "012345", nil
			})}
			cfg.session, err = m.acquire(path)
			if err != nil {
				t.Fatal(err)
			}
			err = runConfigured(t.Context(), &cfg, path, io.Discard, false, func() {})
			if tc.name == "cancel" {
				if !errors.Is(err, context.Canceled) {
					t.Fatal("expected cancellation", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if tc.name != "cancel" {
				if cfg.ATrustDomain != "b" {
					t.Fatal("selected domain lost")
				}
				err = runConfigured(t.Context(), &cfg, path, io.Discard, true, func() {})
				if err == nil || retrySession(err) {
					t.Fatal("interactive challenge should stop reconnect", err)
				}
			}
			want := 2
			if tc.name == "choose" {
				want++
			}
			if prompts != want {
				t.Fatal("unexpected prompt count", prompts)
			}
			if tc.name != "cancel" {
				t.Run("desktopReconnect", func(t *testing.T) {
					cfg.session.beginRetry()
					verified.Store(false)
					err := runConfigured(t.Context(), &cfg, path, io.Discard, true, func() {})
					// A choice of secondary methods still requires a manual connection.
					if tc.kind != "radius" || tc.name == "choose" {
						if err == nil || retrySession(err) || prompts != want || verified.Load() {
							t.Fatalf("expected reconnect to stop without prompting, prompts=%d err=%v", prompts, err)
						}
						return
					}
					if err != nil || prompts != want+1 || !verified.Load() || sent.Load() {
						t.Fatalf("RADIUS reconnect: prompts=%d verified=%t sms=%t err=%v", prompts, verified.Load(), sent.Load(), err)
					}
				})
			}
			if tc.name == "radius" {
				t.Run("cancelReconnect", func(t *testing.T) {
					cfg.session.beginRetry()
					verified.Store(false)
					m.ChallengeUI = challengePromptFunc(func(ch easyconnect.Challenge) (string, error) {
						if ch.Kind != "radius" {
							t.Fatal("unexpected challenge", ch.Kind)
						}
						return "", context.Canceled
					})
					err := runConfigured(t.Context(), &cfg, path, io.Discard, true, func() {})
					if !errors.Is(err, context.Canceled) || retrySession(err) || verified.Load() {
						t.Fatal("canceling RADIUS should stop reconnect before submission", err)
					}
				})
			}
			if d, err := readLocalJSON(testDataPath(t, path)); err != nil || d.ATrustDeviceID != "" {
				t.Fatal("explicit ID should not be persisted", err)
			}
		})
	}
}

func TestATrustTerminalQR(t *testing.T) {
	var img, out bytes.Buffer
	if err := png.Encode(&img, image.NewGray(image.Rect(0, 0, 41, 41))); err != nil {
		t.Fatal(err)
	}
	if err := printBindingQR(&out, img.Bytes()); err != nil || !strings.Contains(out.String(), "█") || !strings.HasPrefix(out.String(), "\033[?1049h") {
		t.Fatal("missing QR", err)
	}
	if err := printBindingQR(&out, []byte("bad")); err == nil {
		t.Fatal("invalid QR accepted")
	}
}

func TestTerminalSelection(t *testing.T) {
	for _, tc := range []struct {
		kind    string
		answers []string
		want    string
	}{
		{"domain", []string{"0", "3", "2"}, "2"},
		{"secondary", []string{"1,2", "1"}, "1"},
		{"device", []string{"1,1", "2,1", "y"}, "2,1"},
		{"device", []string{"1,2", ""}, ""},
		{"device", []string{""}, ""},
	} {
		ch := easyconnect.Challenge{Kind: tc.kind, Choices: []string{"A", "B"}, Required: 2}
		if tc.kind == "domain" || tc.kind == "secondary" {
			ch.Required = 1
		}
		var out strings.Builder
		got, err := promptSelection(ch, &out, func() (string, error) {
			if len(tc.answers) == 0 {
				return "", io.EOF
			}
			v := tc.answers[0]
			tc.answers = tc.answers[1:]
			return v, nil
		})
		if got != tc.want || (tc.want == "" && !errors.Is(err, context.Canceled)) || len(tc.answers) != 0 {
			t.Fatal(got, err)
		}
		if tc.want == "2,1" && !strings.Contains(out.String(), "B\nA\n确认解绑") {
			t.Error("missing confirmation")
		}
	}
}

func TestReconnectAuthFailures(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for _, protocol := range []string{"atrust", "topsec"} {
		t.Run(protocol, func(t *testing.T) {
			var unavailable atomic.Bool
			unavailable.Store(true)
			var submitted atomic.Bool
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/passport/v1/public/authConfig", "/vone/login/auth_param":
					if unavailable.Load() {
						w.WriteHeader(http.StatusServiceUnavailable)
						return
					}
					fmt.Fprintf(w, `{"code":0,"data":{"pubKey":"%x","pubKeyExp":"65537","authServerInfoList":[{"authType":"auth/psw","loginDomain":"a"}]}}`, key.N)
				case "/controller/v1/public/reportEnv":
					fmt.Fprint(w, `{"code":0}`)
				case "/passport/v1/auth/psw":
					submitted.Store(true)
					conn, _, err := w.(http.Hijacker).Hijack()
					if err != nil {
						t.Error(err)
						return
					}
					conn.Close()
				default:
					t.Errorf("unexpected path %s", r.URL.Path)
				}
			}))
			defer srv.Close()
			path := writeConfig(t, fmt.Sprintf("vpn: {protocol: %s, server: '%s', username: demo, password: secret}\nconnection: {tls: {verify: false}}\nnetwork: {mode: tun}\n", protocol, srv.URL))
			cfg, err := loadCommandConfig(path, "login", "", false)
			if err != nil {
				t.Fatal(err)
			}
			login := func() error { return runConfigured(t.Context(), &cfg, path, io.Discard, true, func() {}) }
			if err := login(); !retrySession(err) {
				t.Fatal("temporary failure should retry", err)
			}
			if protocol == "atrust" {
				unavailable.Store(false)
				if err := login(); !submitted.Load() || err == nil || retrySession(err) {
					t.Fatal("uncertain login should stop", err)
				}
			}
		})
	}
}

func TestATrustPrimarySMS(t *testing.T) {
	var sent, verified atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/passport/v1/public/authConfig":
			fmt.Fprint(w, `{"code":0,"data":{"authServerInfoList":[{"authType":"auth/psw","loginDomain":"password"},{"authType":"auth/smsCheckCode","loginDomain":"mobile"}]}}`)
			return
		case "/passport/v1/public/sendSms", "/passport/v1/auth/smsCheckCode":
			var body map[string]any
			if json.NewDecoder(r.Body).Decode(&body) != nil || body["phone"] != "86-13812345678@mobile" {
				t.Error("wrong phone/domain")
			}
			if strings.HasSuffix(r.URL.Path, "sendSms") {
				sent.Add(1)
			} else {
				if body["code"] != "012345" {
					t.Error("incorrect SMS code")
				}
				verified.Add(1)
				http.SetCookie(w, &http.Cookie{Name: "sid", Value: "verified", Path: "/"})
				fmt.Fprint(w, `{"code":0,"data":{"ticket":"ticket"}}`)
				return
			}
		case "/controller/v1/public/reportEnv", "/passport/v1/auth/authCheck":
		case "/passport/v1/user/logout":
			fmt.Fprint(w, `{"code":0}`)
			return
		case "/passport/v1/user/onlineInfo":
			fmt.Fprint(w, `{"code":0,"data":{"username":"demo"}}`)
			return
		default:
			t.Error("unexpected request", r.URL.Path)
		}
		fmt.Fprint(w, `{"code":0}`)
	}))
	defer srv.Close()
	path := writeConfig(t, fmt.Sprintf("vpn: {protocol: atrust, server: '%s', username: '13812345678', atrust: {login_method: sms}}\nconnection: {tls: {verify: false}}\nnetwork: {mode: tun}\n", srv.URL))
	cfg, err := loadCommandConfig(path, "login", "", false)
	if err != nil {
		t.Fatal(err)
	}
	m := Manager{ChallengeUI: challengePromptFunc(func(ch easyconnect.Challenge) (string, error) {
		if ch.Kind != "sms" || ch.Recipient != "****5678" {
			t.Fatal("invalid SMS challenge")
		}
		return "012345", nil
	})}
	cfg.session, err = m.acquire(path)
	if err != nil {
		t.Fatal(err)
	}
	defer cfg.session.release()
	if err = runConfigured(t.Context(), &cfg, path, io.Discard, false, func() {}); err != nil {
		t.Fatal(err)
	}
	if err = runConfigured(t.Context(), &cfg, path, io.Discard, true, func() {}); err == nil || retrySession(err) {
		t.Fatal("unexpected background login", err)
	}
	if sent.Load() != 1 || verified.Load() != 1 || cfg.ATrustDomain != "mobile" {
		t.Fatal("unexpected SMS login flow")
	}
}
