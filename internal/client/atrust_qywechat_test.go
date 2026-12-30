package client

import (
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"uneasyconnect/internal/diagnostic"
	"uneasyconnect/internal/easyconnect"
)

func TestATrustQyWechatLogin(t *testing.T) {
	const callbackPath = "/passport/v1/auth/qywechat"
	const firstState, currentState = "private-discovery-state", "private-login-state"
	for _, scenario := range []string{"instance", "global", "reordered", "stale-state", "missing-agentid"} {
		t.Run(scenario, func(t *testing.T) {
			var configs, callbacks atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/passport/v1/public/authConfig":
					// Domain discovery and the actual login each request a fresh configuration.
					n := configs.Add(1)
					state := currentState
					if n == 1 {
						state = firstState
					}
					qr := map[string]any{
						"appid": "private-appid", "agentid": 789654321, "state": state,
						"redirect_uri": "https://" + r.Host + callbackPath + "?sfDomain=office",
						"qrCodeApiUrl": "https://cdn.example/wwLogin.js",
					}
					if scenario == "missing-agentid" {
						delete(qr, "agentid")
					}
					item := map[string]any{"authType": "auth/qywechat", "loginDomain": "office", "authId": "private-auth-id", "authName": "First"}
					infos := []map[string]any{{"authType": "auth/psw", "loginDomain": "other"}, item}
					if scenario == "reordered" {
						other := map[string]any{"authType": "auth/qywechat", "loginDomain": "office", "authId": "private-other-id", "authName": "Second", "loginUrl": "https://other.example/?state=private-other"}
						if n == 1 {
							infos = append(infos, other)
						} else {
							infos = append([]map[string]any{other}, infos...)
						}
					}
					data := map[string]any{
						"csrfToken":          fmt.Sprintf("private-csrf-%d", n),
						"authServerInfoList": infos,
					}
					if scenario == "global" {
						qr["agentid"] = "789654321"
						data["qyWechatQrcodeConf"] = qr
					} else {
						item["qyWechatQrcodeConf"] = qr
					}
					if err := json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": data}); err != nil {
						t.Error(err)
					}
				case callbackPath:
					callbacks.Add(1)
					q := r.URL.Query()
					if r.Method != http.MethodGet || q.Get("sfDomain") != "office" || q.Get("code") != "private-code" ||
						q.Get("state") != currentState || r.Header.Get("x-csrf-token") != "private-csrf-2" {
						t.Error("callback did not use the current login configuration")
					}
					http.SetCookie(w, &http.Cookie{Name: "sid", Value: "private-session", Path: "/"})
					location := "https://" + r.Host + "/portal/shortcut.html?data=" + url.QueryEscape(`{"ticket":"private-ticket","nextService":"auth/authCheck"}`)
					if scenario == "instance" {
						location = "/portal/qrcode_middle.html?data=" + url.QueryEscape(`{"ticket":"private-ticket"}`) + "&nextService=auth%2FauthCheck"
					}
					w.Header().Set("Location", location)
					w.WriteHeader(http.StatusFound)
				case "/passport/v1/auth/authCheck", "/passport/v1/user/logout":
					fmt.Fprint(w, `{"code":0}`)
				case "/passport/v1/user/onlineInfo":
					fmt.Fprint(w, `{"code":0,"data":{"username":"private-user"}}`)
				default:
					t.Error("unexpected endpoint", r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()

			path := writeConfig(t, fmt.Sprintf("vpn: {protocol: atrust, server: '%s', atrust: {login_method: qywechat}}\nconnection: {tls: {ca: ca.pem}}\nnetwork: {mode: tun}\n", srv.URL))
			ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
			if err := os.WriteFile(filepath.Join(filepath.Dir(path), "ca.pem"), ca, 0600); err != nil {
				t.Fatal(err)
			}
			cfg, err := loadCommandConfig(path, "login", "", false)
			if err != nil {
				t.Fatal(err)
			}
			prompts := 0
			m := Manager{ChallengeUI: challengePromptFunc(func(ch easyconnect.Challenge) (string, error) {
				if ch.Kind == "domain" {
					if scenario != "reordered" || strings.Join(ch.Choices, ",") != "First (office),Second (office)" {
						t.Fatal("incorrect WeCom instances")
					}
					return "1", nil
				}
				prompts++
				u, err := url.Parse(ch.LoginURL)
				if ch.Kind != "oauth2" || ch.Scan == nil || ch.Scan.Mode != "wecom" || err != nil || u.Scheme != "https" || u.Host != "open.work.weixin.qq.com" || u.Path != "/wwopen/sso/qrConnect" {
					t.Fatal("expected a WeCom browser login challenge")
				}
				q := u.Query()
				redirect := srv.URL + callbackPath + "?sfDomain=office"
				if q.Get("login_type") != "jssdk" || q.Get("appid") != "private-appid" || q.Get("agentid") != "789654321" ||
					q.Get("redirect_uri") != redirect || q.Get("state") != currentState {
					t.Fatal("incorrect WeCom QR login parameters")
				}
				state := currentState
				if scenario == "stale-state" {
					state = firstState
				}
				return redirect + "&code=private-code&state=" + state, nil
			})}
			cfg.session, err = m.acquire(path)
			if err != nil {
				t.Fatal(err)
			}
			defer cfg.session.release()
			var log strings.Builder
			ctx := diagnostic.Start(diagnostic.WithSink(t.Context(), func(line string) { fmt.Fprintln(&log, line) }), "atrust")
			err = runConfigured(ctx, &cfg, path, io.Discard, false, func() {})
			success := scenario == "instance" || scenario == "global" || scenario == "reordered"
			if (err == nil) != success || err != nil && (retrySession(err) || strings.Contains(err.Error(), "private-")) {
				t.Fatal("unexpected login outcome", err)
			}
			if success && (cfg.ATrustDomain != "office" || callbacks.Load() != 1) {
				t.Error("expected one callback for the automatically selected domain")
			}
			if !success && callbacks.Load() != 0 {
				t.Error("invalid login reached the callback endpoint")
			}
			wantPrompts := 1
			if scenario == "missing-agentid" {
				wantPrompts = 0
			}
			if prompts != wantPrompts {
				t.Errorf("got %d prompts, want %d", prompts, wantPrompts)
			}
			wantResult := "atrust.callback method=auth/qywechat result=accepted"
			switch scenario {
			case "stale-state":
				wantResult = "atrust.callback method=auth/qywechat result=state_mismatch"
			case "missing-agentid":
				wantResult = "source=instance result=missing_agentid"
				if err == nil || !strings.Contains(err.Error(), "agentid") {
					t.Error("missing field not identified")
				}
			}
			if !strings.Contains(log.String(), "atrust.qywechat") || !strings.Contains(log.String(), wantResult) {
				t.Error("missing WeCom diagnostics", wantResult)
			}
			for _, sensitive := range []string{"private-", "789654321", "office", "open.work.weixin.qq.com", "cdn.example", srv.Listener.Addr().String()} {
				if strings.Contains(log.String(), sensitive) {
					t.Error("WeCom diagnostics disclosed login data")
				}
			}
		})
	}
}

func TestATrustQyWechatProbe(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/passport/v1/public/authConfig" {
			t.Error("probe made a login request")
		}
		fmt.Fprintf(w, `{"code":0,"data":{"authServerInfoList":[
			{"authType":"auth/qywechat","loginDomain":"office","qyWechatQrcodeConf":null},
			{"authType":"auth/qywechat","loginDomain":"other","qyWechatQrcodeConf":{"appid":"private-app","agentid":123456789,"state":"private-state","redirect_uri":"https://other.example/passport/v1/auth/qywechat"}}
		],"qyWechatQrcodeConf":{"appid":"private-app","agentid":123456789,"state":"private-state","redirect_uri":"https://%s/passport/v1/auth/qywechat"}}}`, r.Host)
	}))
	defer srv.Close()
	path := writeConfig(t, fmt.Sprintf("vpn: {protocol: atrust, server: '%s', atrust: {login_method: qywechat}}\nconnection: {tls: {verify: false}}\nnetwork: {mode: tun}\n", srv.URL))
	for _, summary := range []bool{false, true} {
		var out strings.Builder
		report := filepath.Join(t.TempDir(), "debug.log")
		args := []string{"debug", "probe", "-config", path, "-debug-log", report}
		if summary {
			args = append(args, "-summary")
		}
		if err := Run(t.Context(), args, &out); err != nil {
			t.Fatal(err)
		}
		log, err := os.ReadFile(report)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(log), "source=global result=ok sdk=true") ||
			!strings.Contains(string(log), "source=instance result=redirect_gateway_mismatch") {
			t.Fatal("missing diagnostic details")
		}
		if summary && (!strings.Contains(out.String(), "当前登录方式和认证域匹配") || !strings.Contains(out.String(), "回调地址与当前 VPN 服务器或端口不一致") || strings.Count(out.String(), "本机扫码") != 1) {
			t.Fatal("probe did not distinguish usable and unusable entries")
		}
		if !summary && !json.Valid([]byte(out.String())) {
			t.Fatal("invalid JSON")
		}
		for _, secret := range []string{"private-", "123456789", "other.example", "open.work.weixin.qq.com", "redirect_uri"} {
			if strings.Contains(out.String()+string(log), secret) {
				t.Fatal("probe exposed QR configuration")
			}
		}
	}
}
