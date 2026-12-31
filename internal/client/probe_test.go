package client

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"uneasyconnect/internal/atrustref/client/atrust/auth"
)

func TestGatewaySummary(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := os.ReadFile("../topsec/testdata/auth_param.txt")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.Header.Get("Authorization") != "" || r.ContentLength > 0 {
			t.Error("unexpected credential submission")
		}
		switch r.URL.Path {
		case "/por/login_auth.csp":
			fmt.Fprintf(w, "<Auth><TwfID>private-session</TwfID><RSA_ENCRYPT_KEY>%x</RSA_ENCRYPT_KEY><RndImg>1</RndImg></Auth>", key.N)
		case "/passport/v1/public/authConfig":
			fmt.Fprint(w, `{"code":0,"data":{"authServerInfoList":[{"authType":"auth/cas","loginUrl":"https://private-login/"},{"authType":"auth/smsCheckCode","loginDomain":"mobile"}]}}`)
		case "/vone/login/auth_param":
			w.Write(policy)
		default:
			t.Error("unexpected request", r.URL.Path)
		}
	}))
	defer srv.Close()
	for protocol, want := range map[string]string{"easyconnect": "需要图形验证码", "atrust": "手机号短信", "topsec": "SM4"} {
		t.Run(protocol, func(t *testing.T) {
			path := writeConfig(t, fmt.Sprintf("vpn: {protocol: %s, server: '%s'}\nconnection: {tls: {verify: false}}\nnetwork: {mode: tun}\n", protocol, srv.URL))
			var out strings.Builder
			if err := Run(t.Context(), []string{"debug", "probe", "-config", path, "-summary"}, &out); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out.String(), want) || strings.Contains(out.String(), "private-") {
				t.Fatal(out.String())
			}
			profile, err := OpenProfile(path)
			if err != nil {
				t.Fatal(err)
			}
			probe, err := profile.PrepareProbe(path)
			if err != nil {
				t.Fatal(err)
			}
			summary, err := probe(t.Context())
			if err != nil || summary != out.String() {
				t.Fatal(summary, err)
			}
			profile.Connection.TLS.Verify = nil
			untrusted, err := profile.PrepareProbe(path)
			if err != nil {
				t.Fatal(err)
			}
			_, err = untrusted(t.Context())
			var cert *ProbeCertificateError
			if !errors.As(err, &cert) || cert.Server != srv.URL || !strings.Contains(cert.Entry.Message, cert.Fingerprint) {
				t.Fatal("missing gateway certificate", err)
			}
			if summary, err := cert.Retry(t.Context()); err != nil || !strings.Contains(summary, want) || strings.Contains(summary, "已关闭 VPN 服务器证书验证") {
				t.Fatal("retry with pin", summary, err)
			}
			out.Reset()
			if err := Run(t.Context(), []string{"debug", "probe", "-config", path}, &out); err != nil || strings.Contains(out.String(), "private-") {
				t.Fatal(out.String(), err)
			}
			for _, file := range []string{path + legacyATrustID, path + legacyTopsecID, testDataPath(t, path)} {
				if _, err := os.Stat(file); !os.IsNotExist(err) {
					t.Fatal("probe created device ID")
				}
			}
		})
	}
}

func TestProbeSummaryCertificateConfirmation(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/passport/v1/public/authConfig" {
			t.Error("unexpected request")
		}
		fmt.Fprint(w, `{"code":0,"data":{"authServerInfoList":[{"authType":"auth/psw","loginDomain":"office"}]}}`)
	}))
	defer srv.Close()
	path := writeConfig(t, "vpn: {protocol: atrust, server: '"+srv.URL+"'}\nnetwork: {mode: tun}\n")
	ui := &recordCertificateUI{selection: []int{0}}
	manager := &Manager{CertificateUI: ui}
	for i := 0; i < 2; i++ {
		cfg, err := loadCommandConfig(path, "probe", "", false)
		if err != nil {
			t.Fatal(err)
		}
		cfg.probeSummary = true
		cfg.session = testSession(t, manager, "probe")
		if i == 0 {
			// Desktop probes handle the failed handshake in the draft editor.
			if _, err := probeOnce(t.Context(), cfg); err == nil || len(ui.requests) != 0 || ui.saves != 0 {
				t.Fatal("editor probe used the connection confirmation flow")
			}
		}
		var out strings.Builder
		if err := connect(t.Context(), cfg, path, &out, nil); err != nil {
			t.Fatal(err)
		}
		if len(ui.requests) != 1 || ui.saves != 1 || !strings.Contains(out.String(), "office") {
			t.Fatal("expected one approval, a saved pin and a reusable summary", out.String())
		}
	}
}

func TestProbeCertificateRetainsSourceSnapshot(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/passport/v1/public/authConfig" {
			t.Error("unexpected request")
		}
		fmt.Fprint(w, `{"code":0,"data":{"authServerInfoList":[{"authType":"auth/psw","loginDomain":"office"}]}}`)
	}))
	defer srv.Close()
	t.Setenv("TEST_PORTAL", srv.URL)
	path := writeConfig(t, "vpn: {protocol: atrust, server: {env: TEST_PORTAL}}\nnetwork: {mode: tun}\n")
	file, err := OpenProfile(path)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	confirm := func(context.Context, string, string) bool { calls++; return true }
	probe, err := file.PrepareSourceProbe(path, confirm)
	if err != nil {
		t.Fatal(err)
	}
	_, err = probe(t.Context())
	var cert *ProbeCertificateError
	if !errors.As(err, &cert) || cert.Server != srv.URL {
		t.Fatal("missing gateway certificate", err)
	}
	t.Setenv("TEST_PORTAL", "")
	if _, err := cert.Retry(t.Context()); err != nil || calls != 1 {
		t.Fatal("retry read the external source again", err)
	}
	t.Setenv("TEST_PORTAL", srv.URL)
	t.Setenv("EXTERNAL_PIN", strings.Repeat("01", 32))
	file.Sources["connection.tls.fingerprint"] = ValueSource{Env: "EXTERNAL_PIN"}
	probe, err = file.PrepareSourceProbe(path, confirm)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = probe(t.Context()); err == nil || errors.As(err, &cert) || !strings.Contains(err.Error(), "外部来源") {
		t.Fatal("must not overwrite an external fingerprint", err)
	}
}

func TestATrustBrowserProbe(t *testing.T) {
	entries := []auth.AuthInfo{
		{AuthType: "auth/cas", SubType: "default", LoginDomain: "office", LoginURL: "https://private-login/"},
		{AuthType: "auth/cas", LoginDomain: "other", LoginURL: "http://private-login/"},
		{AuthType: "auth/httpsOauth2", LoginDomain: "office"},
		{AuthType: "auth/unknown", LoginDomain: "office"},
	}
	for _, tc := range []struct {
		method, domain string
		match          bool
	}{
		{"cas", "office", true},
		{"cas", "other", false},
		{"cas", "missing", false},
		{"https_oauth2", "office", false},
	} {
		cfg := Config{connectionState: connectionState{ATrustDomain: tc.domain}, probeSummary: true, ATrustMethod: tc.method}
		var out strings.Builder
		if err := writeProbe(&out, &cfg, entries); err != nil {
			t.Fatal(err)
		}
		summary := out.String()
		if strings.Contains(summary, "当前登录方式和认证域匹配") != tc.match ||
			!strings.Contains(summary, "default") || !strings.Contains(summary, "auth/unknown（未接入）") ||
			strings.Count(summary, "未提供有效的 HTTPS 登录地址") != 2 ||
			strings.Contains(summary, "private-") {
			t.Errorf("%s/%s: %s", tc.method, tc.domain, summary)
		}
	}
}

func TestATrustSameDomainProbe(t *testing.T) {
	cfg := Config{connectionState: connectionState{ATrustDomain: "office"}, probeSummary: true, ATrustMethod: "feishu"}
	entry := auth.AuthInfo{AuthType: "auth/feishu", LoginDomain: "office", AuthID: "private-a", LoginURL: "https://private-login/?state=private-state"}
	entries := []auth.AuthInfo{entry, entry, entry}
	entries[2].LoginDomain = "other"
	for _, tc := range []struct{ id, want string }{
		{"private-b", "连接时需从 2 个登录入口中选择一个"},
		{"private-a", "同域登录入口缺少唯一的 authId"},
	} {
		entries[1].AuthID = tc.id
		var out strings.Builder
		if err := writeProbe(&out, &cfg, entries); err != nil {
			t.Fatal(err)
		}
		summary := out.String()
		if !strings.Contains(summary, tc.want) || strings.Contains(summary, "private-") ||
			strings.Count(summary, "手动回调") != len(entries) ||
			strings.Contains(summary, "当前登录方式和认证域匹配") != (tc.id != entry.AuthID) {
			t.Errorf("unexpected probe summary %q", summary)
		}
	}
}
