package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"image/png"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/boombuler/barcode"
	"github.com/boombuler/barcode/qr"

	"uneasyconnect/internal/resourceinfo"
)

func TestWebOnlyATrust(t *testing.T) {
	var reads atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/passport/v1/public/authConfig":
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "demo", Path: "/"})
			fmt.Fprint(w, `{"code":0,"data":{"isLogin":1,"authServerInfoList":[{"authType":"auth/psw","loginDomain":"office"}]}}`)
		case "/passport/v1/user/onlineInfo":
			fmt.Fprint(w, `{"code":0,"data":{"username":"demo"}}`)
		case "/passport/v1/user/logout":
			fmt.Fprint(w, `{"code":0}`)
		case "/controller/v1/user/clientResource":
			body, err := io.ReadAll(r.Body)
			if err != nil || reads.Add(1) == 2 && string(body) != `{"resourceType":{"appList":{}}}` {
				t.Error("unexpected application query")
			}
			fmt.Fprint(w, `{"code":0,"data":{"appList":{"data":{"appInfo":[{"groupName":"研发","apps":[{"accessModel":"WEB","name":"Site","accessAddress":"https://site.test/office?token=hidden"},{"accessModel":"L3VPN","name":"Database","addressList":[{"host":"db.test","port":"3306","protocol":"tcp"}]}]}]}}}}`)
		default:
			t.Error("unexpected tunnel request", r.URL.Path)
		}
	}))
	defer srv.Close()
	path := writeConfig(t, fmt.Sprintf("vpn: {protocol: atrust, server: '%s', username: demo, password: sample}\nconnection: {tls: {verify: false}}\nnetwork: {mode: web}\n", srv.URL))
	var out bytes.Buffer
	if err := Run(t.Context(), []string{"debug", "apps", "-config", path}, &out); err != nil || !strings.Contains(out.String(), "site.test") || strings.Contains(out.String(), "hidden") {
		t.Fatal(err, out.String())
	}
	out.Reset()
	if err := Run(t.Context(), []string{"debug", "resources", "-config", path, "-search", "DB.TEsT"}, &out); err != nil {
		t.Fatal(err)
	}
	var catalog []resourceinfo.Entry
	if err := json.Unmarshal(out.Bytes(), &catalog); err != nil || len(catalog) != 1 || catalog[0].Port != "3306" || catalog[0].Group != "研发" {
		t.Fatal("unexpected resource output", err, out.String())
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var got []WebApplication
	manager := Manager{
		OnWebApps:   func(_ string, apps []WebApplication) { got = apps },
		OnResources: func(_ string, entries []resourceinfo.Entry) { catalog = entries },
	}
	if err := manager.Connect(ctx, path, &out, func(ready bool, _ string) {
		if ready {
			cancel()
		}
	}); err != nil || len(got) != 1 || got[0].Address != "https://site.test/office" {
		t.Fatal(err, got)
	}
	if reads.Load() != 3 || len(catalog) != 1 || catalog[0].BrowserURL != got[0].Address || catalog[0].Address != "site.test" || catalog[0].Group != "研发" {
		t.Fatal("expected one web-only snapshot, no extra request", reads.Load(), catalog)
	}
	var cli bytes.Buffer
	showWebApps(&Config{connectionState: connectionState{session: &session{manager: &Manager{}}}}, catalog, &cli, true)
	if !strings.Contains(cli.String(), "https://site.test/office") {
		t.Fatal("CLI web output missing")
	}
}

func TestTerminalGatewayQR(t *testing.T) {
	code, err := qr.Encode("demo", qr.M, qr.Auto)
	if err != nil {
		t.Fatal(err)
	}
	var original, scaled, expected, got bytes.Buffer
	if err := png.Encode(&original, code); err != nil {
		t.Fatal(err)
	}
	n := code.Bounds().Dx() * 8
	large, err := barcode.Scale(code, n, n)
	if err != nil {
		t.Fatal(err)
	}
	if err := png.Encode(&scaled, large); err != nil {
		t.Fatal(err)
	}
	if err := printGatewayQR(&expected, original.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := printGatewayQR(&got, scaled.Bytes()); err != nil || got.String() != expected.String() {
		t.Fatal("scaled QR modules changed", err)
	}
}

func TestATrustPasswordSavedAfterGatewayConfirmation(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/passport/v1/public/authConfig":
			fmt.Fprintf(w, `{"code":0,"data":{"pubKey":"%x","pubKeyExp":"65537","antiReplayRand":"nonce","authServerInfoList":[{"authType":"auth/psw","loginDomain":"office"}]}}`, key.N)
		case "/passport/v1/auth/psw":
			fmt.Fprint(w, `{"code":0,"data":{"nextService":"auth/modifyPwd"}}`)
		case "/passport/v1/auth/modifyPwd":
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "demo", Path: "/"})
			fmt.Fprint(w, `{"code":0,"data":{"nextService":"auth/authCheck"}}`)
		case "/passport/v1/auth/authCheck", "/passport/v1/user/logout":
			fmt.Fprint(w, `{"code":0}`)
		case "/passport/v1/user/onlineInfo":
			fmt.Fprint(w, `{"code":0,"data":{"username":"admin"}}`)
		default:
			t.Error(r.URL.Path)
		}
	}))
	defer srv.Close()
	path := writeConfig(t, fmt.Sprintf("vpn: {protocol: atrust, server: '%s', username: admin, password: old-password}\nconnection: {tls: {verify: false}}\nnetwork: {mode: tun}\n", srv.URL))
	cfg, err := loadCommandConfig(path, "login", "", false)
	if err != nil {
		t.Fatal(err)
	}
	ui := &topsecPasswordUI{}
	m := Manager{ChallengeUI: challengePromptFunc(nil)}
	cfg.session, err = m.acquire(path)
	if err != nil {
		t.Fatal(err)
	}
	defer cfg.session.release()
	cfg.passwordUI = ui
	if err := runConfigured(t.Context(), &cfg, path, &bytes.Buffer{}, false, func() {}); err != nil {
		t.Fatal(err)
	}
	updated, err := loadConfig(path)
	if err != nil || updated.Password != "new-password" || !ui.saved || ui.prompts != 1 {
		t.Fatal(err, ui)
	}
}
