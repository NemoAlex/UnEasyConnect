package main

import (
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"image"
	"image/png"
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

func TestATrustQRAndPasswordWindows(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("uses in-process gateway")
	}
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []string{"qr", "dismiss", "rename"} {
		t.Run(scenario, func(t *testing.T) {
			authType, opts, state := "auth/qrcode", "atrust: {login_method: qrcode}", "等待验证"
			if scenario == "rename" {
				authType, opts, state = "auth/psw", "username: demo, password: old-password", "等待修改密码"
			}
			var confirmed atomic.Bool
			var posts atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/passport/v1/public/authConfig":
					fmt.Fprintf(w, `{"code":0,"data":{"pubKey":"%x","pubKeyExp":"65537","antiReplayRand":"nonce","authServerInfoList":[{"authType":%q,"loginDomain":"office"}]}}`, key.N, authType)
				case "/passport/v1/public/qrcode":
					png.Encode(w, image.NewGray(image.Rect(0, 0, 60, 60)))
				case "/passport/v1/user/qrcodeAuthStatus":
					value := "scanned"
					if confirmed.Load() {
						value = "confirmed"
					}
					fmt.Fprintf(w, `{"code":0,"data":{"uuid":"private-id","status":%q}}`, value)
				case "/passport/v1/auth/psw":
					fmt.Fprint(w, `{"code":0,"data":{"nextService":"auth/modifyPwd","modifyPwdCode":75500402,"pwdRulePrompt":"rule-example"}}`)
				case "/passport/v1/auth/qrcode", "/passport/v1/auth/modifyPwd":
					posts.Add(1)
					if scenario == "rename" {
						if r.FormValue("newUserName") != "next-user" || r.FormValue("newPassword") == "" {
							t.Error("missing new account info")
						}
					} else if !confirmed.Load() {
						t.Error("submitted before phone approval")
					}
					http.SetCookie(w, &http.Cookie{Name: "sid", Value: "demo", Path: "/"})
					fmt.Fprint(w, `{"code":0}`)
				case "/passport/v1/user/onlineInfo":
					fmt.Fprint(w, `{"code":0,"data":{"username":"demo"}}`)
				case "/controller/v1/user/clientResource":
					fmt.Fprint(w, `{"code":0,"data":{"appList":{"data":{"appInfo":[{"apps":[{"accessModel":"WEB","name":"Site","accessAddress":"https://site.test/"}]}]}}}}`)
				case "/passport/v1/user/logout":
					fmt.Fprint(w, `{"code":0}`)
				default:
					t.Error(r.URL.Path)
				}
			}))
			defer server.Close()
			dir := t.TempDir()
			path := filepath.Join(dir, "office.yaml")
			data := fmt.Sprintf("vpn: {protocol: atrust, server: '%s', %s}\nconnection: {tls: {verify: false}}\nnetwork: {mode: web}\n", server.URL, opts)
			if err := os.WriteFile(path, []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
			var c *controller
			app := nsgotest.StartApp(t, func(cx *core.Scope) {
				c = start(cx, dir)
				c.connect(path)
			}, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
			app.WaitUntil(3*time.Second, func() bool { return c.sessions[path] != nil && c.sessions[path].state == state })
			if scenario == "rename" {
				win := app.Surface("title:修改密码 · office")
				win.Press("修改并保存")
				win.Find("text:请输入新账号名")
				win.Type("id:新账号名", "next-user")
				win.Type("id:新密码", "new-password")
				win.Type("id:确认新密码", "new-password")
				win.Press("修改并保存")
			} else {
				win := app.Surface("title:扫码登录 · office")
				win.WaitFor("text:扫码成功，请在手机上确认登录。", 2*time.Second)
				if win.Exists("text:验证") || posts.Load() != 0 {
					t.Error("expected automatic phone approval")
				}
				if scenario == "dismiss" {
					win.Press("取消")
					app.WaitUntil(3*time.Second, func() bool { return !c.active() })
					if posts.Load() != 0 || c.openWindows != 1 {
						t.Error("canceled QR submitted or left window open")
					}
					return
				}
				confirmed.Store(true)
			}
			app.WaitUntil(3*time.Second, func() bool { return c.sessions[path] != nil && c.sessions[path].state == "已连接" })
			app.Post(func() { c.stop(path) })
			app.WaitUntil(3*time.Second, func() bool { return !c.active() })
			if posts.Load() != 1 || c.openWindows != 1 {
				t.Fatal("unexpected login count or window left open", posts.Load(), c.openWindows)
			}
			if strings.Contains(c.history[path], "private-id") || strings.Contains(c.history[path], "new-password") {
				t.Error("sensitive login data in history")
			}
			if scenario == "rename" {
				f, err := client.OpenProfile(path)
				if err != nil || f.VPN.Username != "next-user" || f.VPN.Password != "new-password" || c.file.VPN.Username != f.VPN.Username {
					t.Fatal("saved credentials and editor do not match", err)
				}
			}
		})
	}
}

func TestRemoveProfileDeletesLocalData(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("simulated desktop platform")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "office.yaml")
	if err := os.WriteFile(path, []byte("vpn: {protocol: atrust, server: 'https://vpn.example.com', username: demo, password: secret}\nnetwork: {mode: socks}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	legacy := path + ".atrust-device-id"
	if err := os.WriteFile(legacy, []byte("00112233445566778899aabbccddeeff"), 0600); err != nil {
		t.Fatal(err)
	}
	var c *controller
	app := nsgotest.StartApp(t, func(cx *core.Scope) {
		c = start(cx, dir)
	}, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	info, err := c.manager.LocalData(path)
	if err != nil || info.ATrustDeviceID == "" {
		t.Fatal("missing migrated device ID", err)
	}
	removed := false
	app.Post(func() { removed = c.remove(path) })
	app.WaitUntil(2*time.Second, func() bool { return removed })
	if _, err := os.Stat(info.Path); !os.IsNotExist(err) {
		t.Fatalf("expected %s to be deleted on profile remove, err=%v", info.Path, err)
	}
}
