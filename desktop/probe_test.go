package main

import (
	"crypto/sha256"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"uneasyconnect/internal/client"
)

func TestProbeUnsavedProfile(t *testing.T) {
	t.Run("normal", func(t *testing.T) { probeUnsaved(t, false) })
	t.Run("SPA", func(t *testing.T) { probeUnsaved(t, true) })
}
func probeUnsaved(t *testing.T, spa bool) {
	if nsgotest.Target() != "" {
		t.Skip("in-process editor")
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if spa && r.URL.Path == "/public/manifest" {
			fmt.Fprint(w, `{"code":0,"data":{"server":"aTrust"}}`)
			return
		}
		if r.Method != "GET" || r.URL.Path != "/passport/v1/public/authConfig" {
			t.Error("unexpected request")
		}
		fmt.Fprint(w, `{"code":0,"data":{"authServerInfoList":[{"authType":"auth/smsCheckCode","loginDomain":"mobile"}]}}`)
	}))
	defer srv.Close()
	dir := t.TempDir()
	app := nsgotest.StartApp(t, func(cx *core.Scope) { start(cx, dir) }, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	w := app.Surface("title:UnEasyConnect")
	w.Press("id:添加配置")
	w.Type("id:配置名称", "office")
	w.Press("确定")
	w.Press("aTrust")
	w.Type("id:VPN 服务器地址", srv.URL)
	if spa {
		udp, err := net.ListenPacket("udp", srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer udp.Close()
		if w.Exists("id:SPA 安全码") {
			t.Fatal("SPA visible when disabled")
		}
		w.Press("id:启用 SPA")
		if !w.Find("id:SPA 安全码").Input.Masked {
			t.Fatal("unmasked saved SPA field")
		}
	}
	w.Press("高级设置")
	w.Press("id:忽略 VPN 服务器证书错误")
	w.Press("检测 VPN 服务器")
	result := app.Surface("title:VPN 服务器检测 · office")
	if spa {
		app.WaitUntil(time.Second, func() bool { return len(app.Surfaces()) >= 3 })
		prompt := app.Surface("title:SPA 安全码 · office")
		prompt.Type("id:SPA 安全码", "j7vU-uv2V-GrJu")
		prompt.Press("验证")
	}
	result.WaitForGone("text:正在读取 VPN 服务器登录信息…", 3*time.Second)
	if !strings.Contains(result.Dump(), "手机号短信") {
		t.Fatal(result.Dump())
	}
	result.Press("关闭")
	if _, err := os.Stat(filepath.Join(dir, "office.yaml")); !os.IsNotExist(err) {
		t.Fatal("probe saved credentials")
	}
}

func TestProbeGatewayCertificate(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("in-process editor")
	}
	for _, scenario := range []string{"accept", "changed", "close", "edit", "switch"} {
		t.Run(scenario, func(t *testing.T) {
			var hits atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" || r.URL.Path != "/passport/v1/public/authConfig" || r.Header.Get("Authorization") != "" {
					t.Error("unexpected credential submission")
				}
				hits.Add(1)
				fmt.Fprint(w, `{"code":0,"data":{"authServerInfoList":[{"authType":"auth/smsCheckCode","loginDomain":"mobile"}]}}`)
			}))
			defer srv.Close()
			dir := t.TempDir()
			path := filepath.Join(dir, "office.yaml")
			var c *controller
			app := nsgotest.StartApp(t, func(cx *core.Scope) { c = start(cx, dir) }, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
			main := app.Surface("title:UnEasyConnect")
			main.Press("id:添加配置")
			main.Type("id:配置名称", "office")
			main.Press("确定")
			main.Press("aTrust")
			main.Type("id:VPN 服务器地址", srv.URL)
			main.Type("id:用户名", "demo")
			main.Type("id:密码", "secret")
			pin := fmt.Sprintf("%X", sha256.Sum256(srv.Certificate().Raw))
			want := pin
			if scenario == "changed" {
				old := strings.Repeat("12", 32)
				main.Press("高级设置")
				main.Type("id:VPN 服务器证书指纹1", old)
				want = old + ", " + pin
			}
			main.Press("检测 VPN 服务器")
			win := app.Surface("title:VPN 服务器检测 · office")
			const action = "加入白名单并重新检测"
			win.WaitFor(action, 4*time.Second)
			if !strings.Contains(win.Dump(), pin) || len(app.Surfaces()) != 2 || hits.Load() != 0 {
				t.Fatal("expected a single inline confirmation before any HTTP request", win.Dump())
			}
			if scenario == "changed" {
				win.Find("text:证书指纹已变更，请重新核对")
			}
			switch scenario {
			case "close":
				win.Press("关闭")
			case "edit", "switch":
				if scenario == "edit" {
					main.Type("id:VPN 服务器地址", ".changed")
				} else {
					app.Post(func() { c.add("other", client.ProfileFile{}) })
					app.WaitUntil(time.Second, func() bool { return c.path != path })
				}
				win.Press(action)
				win.WaitFor("text:配置已更改或正在连接，请重新检测 VPN 服务器。", time.Second)
				win.Press("关闭")
			default:
				win.Press(action)
				win.WaitForGone("text:正在读取 VPN 服务器登录信息…", 4*time.Second)
				if hits.Load() != 1 || !strings.Contains(win.Dump(), "手机号短信") || strings.Contains(win.Dump(), action) {
					t.Fatal("failed to retry once", win.Dump())
				}
				win.Press("关闭")
			}
			app.WaitUntil(time.Second, func() bool { return len(app.Surfaces()) == 1 })
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatal("probe wrote profile")
			}
			if scenario != "accept" && scenario != "changed" {
				if hits.Load() != 0 || c.file.Connection.TLS.Fingerprint != "" || strings.Join(c.rulesDraft.pins, "") != "" {
					t.Fatal("unapproved or stale fingerprint")
				}
				return
			}
			if !c.dirty || c.file.Connection.TLS.Fingerprint != want || strings.Join(c.rulesDraft.pins, ", ") != want {
				t.Fatal("missing draft pins")
			}
			main.Press("检测 VPN 服务器")
			again := app.Surface("title:VPN 服务器检测 · office")
			again.WaitForGone("text:正在读取 VPN 服务器登录信息…", 4*time.Second)
			if hits.Load() != 2 || !strings.Contains(again.Dump(), "手机号短信") {
				t.Fatal("failed to reuse the draft", again.Dump())
			}
			again.Press("关闭")
			main.Press("保存配置")
			f, err := client.OpenProfile(path)
			if err != nil || f.Connection.TLS.Fingerprint != want || f.VPN.Password != "secret" {
				t.Fatal("explicit save did not preserve the profile", err)
			}
		})
	}
}

func TestSPACodeFollowsGatewayInDraft(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("in-process editor")
	}
	dir := t.TempDir()
	app := nsgotest.StartApp(t, func(cx *core.Scope) { start(cx, dir) }, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	w := app.Surface("title:UnEasyConnect")
	w.Press("id:添加配置")
	w.Type("id:配置名称", "office")
	w.Press("确定")
	w.Press("aTrust")
	w.Type("id:VPN 服务器地址", "https://vpn.example")
	w.Press("id:启用 SPA")
	w.Type("id:用户名", "demo")
	w.Type("id:密码", "password")
	w.Type("id:SPA 安全码", "AbC1-xyZ2-XpQr")
	w.Type("id:VPN 服务器地址", ":8443")
	if w.Find("id:SPA 安全码").Text != "" {
		t.Fatal("previous code visible on a different port")
	}
	w.Type("id:SPA 安全码", "AbC1-xyZ2-XpQs")
	w.Clear("id:VPN 服务器地址")
	w.Type("id:VPN 服务器地址", "https://VPN.example:443/")
	w.Press("保存配置")
	w.Find("text:配置已保存")
	b, err := os.ReadFile(filepath.Join(dir, "office.yaml"))
	if err != nil || !strings.Contains(string(b), "AbC1-xyZ2-XpQr") || strings.Contains(string(b), "AbC1-xyZ2-XpQs") {
		t.Fatal("wrong credential saved")
	}
	w.Press("id:启用 SPA")
	w.Press("保存配置")
	w.Find("text:配置已保存")
	b, err = os.ReadFile(filepath.Join(dir, "office.yaml"))
	if err != nil || strings.Contains(string(b), "spa_code") || strings.Contains(string(b), "spa_enabled") || strings.Contains(string(b), "AbC1-") {
		t.Fatal("disabled SPA retained a literal security code or changed the legacy YAML schema", err)
	}
	w.Press("id:启用 SPA")
	if w.Find("id:SPA 安全码").Text != "" {
		t.Fatal("saved security code reappeared after disabling SPA")
	}
}

func TestProbeSPAPromptReopen(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("in-process editor")
	}
	dir := t.TempDir()
	profile := "vpn: {protocol: atrust, server: 'https://127.0.0.1:1', atrust: {spa_enabled: true}}\nnetwork: {mode: web}\n"
	if err := os.WriteFile(filepath.Join(dir, "office.yaml"), []byte(profile), 0600); err != nil {
		t.Fatal(err)
	}
	app := nsgotest.StartApp(t, func(cx *core.Scope) { start(cx, dir) }, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	w := app.Surface("title:UnEasyConnect")
	w.Press("office")
	for _, action := range []string{"cancel", "close", "invalid"} {
		w.Press("检测 VPN 服务器")
		app.WaitUntil(time.Second, func() bool { return len(app.Surfaces()) == 3 })
		prompt := app.Surface("title:SPA 安全码 · office")
		if field := prompt.Find("id:SPA 安全码"); !field.Focused || !field.Input.Masked || field.Text != "" {
			t.Fatalf("%s: expected an empty focused secure field", action)
		}
		switch action {
		case "cancel":
			prompt.Press("取消")
		case "close":
			prompt.Close()
		case "invalid":
			prompt.Type("id:SPA 安全码", "bad")
			prompt.Press("验证")
		}
		result := app.Surface("title:VPN 服务器检测 · office")
		result.WaitForGone("text:正在读取 VPN 服务器登录信息…", time.Second)
		if action == "invalid" && !strings.Contains(result.Dump(), "安全码格式错误") {
			t.Fatal(result.Dump())
		}
		result.Close()
		app.WaitUntil(time.Second, func() bool { return len(app.Surfaces()) == 1 })
	}
}
