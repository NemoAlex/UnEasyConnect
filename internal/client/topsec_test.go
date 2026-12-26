package client

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"uneasyconnect/internal/diagnostic"
	"uneasyconnect/internal/easyconnect"
)

func TestPrivateTopsecConfigParity(t *testing.T) {
	a, b := os.Getenv("TOPSEC_COMPARE_ORIGINAL"), os.Getenv("TOPSEC_COMPARE_CLI")
	if a == "" || b == "" {
		t.Skip("private config comparison not requested")
	}
	raw, err := os.ReadFile(a)
	if err != nil {
		t.Fatal(err)
	}
	var original struct{ Server, Username, Password string }
	if json.Unmarshal(raw, &original) != nil {
		t.Fatal("invalid original config")
	}
	cfg, err := loadConfig(b)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server != original.Server {
		t.Error("server differs")
	}
	if cfg.Username != original.Username {
		t.Error("username differs")
	}
	if cfg.Password != original.Password {
		t.Error("password differs")
	}
}

func TestTopsecCLILoginEncoding(t *testing.T) {
	fixture, err := os.ReadFile("../../internal/topsec/testdata/auth_param.txt")
	if err != nil {
		t.Fatal(err)
	}
	policy := strings.ReplaceAll(strings.ReplaceAll(string(fixture), `auth_protocol:"1"`, `auth_protocol:"0"`), `data_protocol:"1"`, `data_protocol:"0"`)
	posts := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/vone/login/auth_param":
			io.WriteString(w, policy)
		case "/":
			io.WriteString(w, "portal")
		case "/vone/login/logout":
			io.WriteString(w, `{"Ret":0}`)
		case "/vone/login/user_pswd":
			posts++
			r.ParseForm()
			user, e1 := base64.StdEncoding.DecodeString(r.Form.Get("U"))
			password, e2 := base64.StdEncoding.DecodeString(r.Form.Get("P"))
			identity, e3 := base64.StdEncoding.DecodeString(r.Form.Get("S_CODE"))
			if e1 != nil || e2 != nil || string(user) != "test_User" || string(password) != "Test#123+&" || e3 != nil || len(identity) != 16 {
				t.Error("CLI changed authentication values")
			}
			io.WriteString(w, `{"Ret":0,"user_param":{"topafasfasfassession_id":"test-session"}}`)
		default:
			t.Error("unexpected path")
		}
	}))
	defer server.Close()
	cfg := map[string]any{
		"vpn":        map[string]any{"protocol": "topsec", "server": server.URL, "username": "test_User", "password": "Test#123+&"},
		"connection": map[string]any{"timeout": "1s", "tls": map[string]any{"verify": false}},
		"network":    map[string]any{"mode": "tun"},
	}
	raw, _ := json.Marshal(cfg)
	path := filepath.Join(t.TempDir(), "config.json")
	os.WriteFile(path, raw, 0600)
	if err := Run(context.Background(), []string{"debug", "login", "-config", path}, io.Discard); err != nil {
		t.Fatal(err)
	}
	if posts != 1 {
		t.Fatal("unexpected credential retry")
	}
}

func TestTopsecTOTPSourceCLI(t *testing.T) {
	policy, err := os.ReadFile("../topsec/testdata/auth_param.txt")
	if err != nil {
		t.Fatal(err)
	}
	var posts atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/vone/login/auth_param":
			io.WriteString(w, strings.ReplaceAll(string(policy), `protocol:"1"`, `protocol:"0"`))
		case "/":
		case "/vone/login/user_pswd":
			if posts.Add(1) == 1 {
				if r.FormValue("SMS") != "" {
					t.Error("code sent before challenge")
				}
				io.WriteString(w, `{"Ret":-40192}`)
				return
			}
			if r.FormValue("SMS") != "001234" {
				t.Error("missing dynamic code")
			}
			io.WriteString(w, `{"Ret":0,"topafasfasfassession_id":"session"}`)
		case "/vone/login/logout":
			io.WriteString(w, `{"Ret":0}`)
		default:
			t.Error("unexpected request")
		}
	}))
	defer srv.Close()
	t.Setenv("UEC_TOPSEC_OTP", "001234")
	path := writeConfig(t, fmt.Sprintf("vpn: {protocol: topsec, server: '%s', username: demo, password: example, totp_code: {env: UEC_TOPSEC_OTP}}\nconnection: {tls: {verify: false}}\nnetwork: {mode: tun}\n", srv.URL))
	var out strings.Builder
	if err := Run(t.Context(), []string{"debug", "login", "-config", path}, &out); err != nil || posts.Load() != 2 || strings.Contains(out.String(), "001234") {
		t.Fatal("configured CLI TOTP failed", err)
	}
}

func TestTopsecChallengeUI(t *testing.T) {
	policy, err := os.ReadFile("../topsec/testdata/auth_param.txt")
	if err != nil {
		t.Fatal(err)
	}
	var posts atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/vone/login/auth_param":
			io.WriteString(w, strings.ReplaceAll(string(policy), `protocol:"1"`, `protocol:"0"`))
		case "/":
		case "/vone/login/user_pswd":
			switch posts.Add(1) {
			case 1:
				io.WriteString(w, `{"Ret":-40190,"otp":"demo|JBSWY3DPEHPK3PXP"}`)
			case 2:
				if r.FormValue("SMS") != "012345" {
					t.Error("missing enrollment answer")
				}
				w.Header().Add("Set-Cookie", "topsecsvkkk=private-value; Secure")
				io.WriteString(w, `{"Ret":-40077}`)
			default:
				t.Error("unexpected retry")
			}
		case "/vone/login/user_pswd_r":
			if posts.Add(1) != 3 || r.FormValue("SMS") != "" {
				t.Error("unexpected takeover or reused TOTP")
			}
			io.WriteString(w, `{"Ret":0,"topafasfasfassession_id":"test-session"}`)
		case "/vone/login/logout":
			io.WriteString(w, `{"Ret":0}`)
		default:
			t.Error("unexpected request")
		}
	}))
	defer srv.Close()
	data := fmt.Sprintf("vpn: {protocol: topsec, server: '%s', username: demo, password: example, totp_code: {file: missing}}\nconnection: {tls: {verify: false}}\nnetwork: {mode: tun}\n", srv.URL)
	path := writeConfig(t, data)
	cfg, err := loadCommandConfig(path, "login", "", false)
	if err != nil {
		t.Fatal(err)
	}
	var prompts []string
	m := Manager{ChallengeUI: challengePromptFunc(func(ch easyconnect.Challenge) (string, error) {
		prompts = append(prompts, ch.Kind)
		switch ch.Kind {
		case "bind-totp":
			if len(ch.Image) == 0 {
				t.Error("missing QR")
			}
			return "012345", nil
		case "topsec-kick":
			return "确认", nil
		default:
			return "", context.Canceled
		}
	})}
	cfg.session, err = m.acquire(path)
	if err != nil {
		t.Fatal(err)
	}
	defer cfg.session.release()
	var log strings.Builder
	ctx := diagnostic.Start(diagnostic.WithSink(t.Context(), func(line string) { log.WriteString(line) }), "topsec")
	if err := runConfigured(ctx, &cfg, path, io.Discard, false, func() {}); err != nil || posts.Load() != 3 || strings.Join(prompts, ",") != "bind-totp,topsec-kick" {
		t.Fatal("unexpected UI result", prompts, err)
	}
	if after, err := os.ReadFile(path); err != nil || string(after) != data {
		t.Fatal("enrollment overwrote profile")
	}
	if !strings.Contains(log.String(), "topsec-kick") {
		t.Fatal("missing challenge diagnostics")
	}
	for _, secret := range []string{"private-value", "JBSWY3DPEHPK3PXP", "012345", "test-session", "otpauth:"} {
		if strings.Contains(log.String(), secret) {
			t.Fatal("sensitive authentication material in diagnostics")
		}
	}
}
