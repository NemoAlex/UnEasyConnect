package main

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"uneasyconnect/internal/client"
)

func TestDesktopDomainSwitch(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("uses local gateway and in-process controller")
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []string{"saved", "temporary", "failed", "cancel", "changed", "reused"} {
		t.Run(scenario, func(t *testing.T) {
			var logins, logouts, configs atomic.Int32
			var second atomic.Bool
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/passport/v1/public/authConfig":
					if scenario == "reused" && configs.Add(1) > 1 {
						http.SetCookie(w, &http.Cookie{Name: "sid", Value: "existing", Path: "/"})
						fmt.Fprint(w, `{"code":0,"data":{"isLogin":1}}`)
						return
					}
					fmt.Fprintf(w, `{"code":0,"data":{"pubKey":"%x","pubKeyExp":"65537","antiReplayRand":"nonce","authServerInfoList":[{"authType":"auth/psw","loginDomain":"a","authName":"员工"},{"authType":"auth/cas","loginDomain":"other"},{"authType":"auth/psw","loginDomain":"b","authName":"访客"},{"authType":"auth/psw","loginDomain":"b","authName":"重复"}]}}`, key.N)
				case "/passport/v1/auth/psw":
					var body struct{ Username string }
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
						t.Error(err)
					}
					n := logins.Add(1)
					want := "demo@a"
					if n == 2 {
						want = "demo@b"
					}
					if body.Username != want || logouts.Load() != n-1 {
						t.Errorf("login %d %q, logouts %d", n, body.Username, logouts.Load())
					}
					second.Store(n == 2)
					http.SetCookie(w, &http.Cookie{Name: "sid", Value: "mock", Path: "/"})
					fmt.Fprint(w, `{"code":0,"data":{"ticket":"mock"}}`)
				case "/passport/v1/user/onlineInfo":
					fmt.Fprint(w, `{"code":0,"data":{"username":"demo"}}`)
				case "/passport/v1/user/logout":
					logouts.Add(1)
					fmt.Fprint(w, `{"code":0}`)
				case "/controller/v1/user/clientResource":
					if second.Load() && scenario == "failed" {
						fmt.Fprint(w, `{"code":0,"data":{}}`)
						return
					}
					if second.Load() && scenario == "cancel" {
						io.Copy(io.Discard, r.Body)
						<-r.Context().Done()
						return
					}
					fmt.Fprint(w, `{"code":0,"data":{"appList":{"data":{"appInfo":[{"apps":[{"accessModel":"WEB","name":"Site","accessAddress":"https://site.test/"}]}]}}}}`)
				default:
					t.Error(r.URL.Path)
				}
			}))
			defer srv.Close()
			dir := t.TempDir()
			path := filepath.Join(dir, "demo.yaml")
			fixed := ", atrust: {auth_domain: a}"
			if scenario == "temporary" {
				fixed = ""
			}
			data := fmt.Sprintf("vpn: {protocol: atrust, server: '%s', username: demo, password: fake%s}\nconnection: {reconnect: false, tls: {verify: false}}\nnetwork: {mode: web}\n", srv.URL, fixed)
			if err := os.WriteFile(path, []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
			var c *controller
			app := nsgotest.StartApp(t, func(cx *core.Scope) { c = start(cx, dir) }, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
			w := app.Surface("title:UnEasyConnect")
			w.Press("id:content >> text:连接")
			const wait = 4 * time.Second
			if scenario == "temporary" {
				app.WaitUntil(wait, func() bool { return c.sessions[path] != nil && c.sessions[path].state == "等待验证" })
				dlg := app.Surface("title:选择认证域 · demo")
				dlg.Press("id:记住认证域")
				dlg.Press("id:option-1")
				dlg.Press("继续登录")
			}
			w.WaitFor("id:切换认证域", wait)
			w.Press("id:切换认证域")
			if items := app.PopupMenu; len(items) != 2 || !items[0].Checked || items[1].Checked || items[1].Label != "访客" {
				t.Fatalf("menu: %+v", items)
			}
			app.ChoosePopup("员工")
			if scenario == "changed" {
				if err := os.WriteFile(path, []byte(data+"# external\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			w.Press("id:切换认证域")
			app.ChoosePopup("访客")
			check := func(want string) {
				t.Helper()
				file, err := client.OpenProfile(path)
				if err != nil {
					t.Fatal(err)
				}
				got := ""
				if file.VPN.ATrust != nil {
					got = file.VPN.ATrust.AuthDomain
				}
				if got != want {
					t.Fatalf("domain %q, expected %q", got, want)
				}
			}
			switch scenario {
			case "changed":
				app.WaitUntil(wait, func() bool { return c.errorWindows[path] != nil })
				if logouts.Load() != 0 || logins.Load() != 1 {
					t.Fatal("disconnected before checking revision")
				}
			case "failed", "reused":
				app.WaitUntil(wait, func() bool { return c.errorWindows[path] != nil })
				check("a")
				if scenario == "failed" {
					app.Surface("title:连接提示 · demo").Press("重连原认证域")
					w.WaitFor("id:切换认证域", wait)
					if logins.Load() != 3 {
						t.Fatal(logins.Load())
					}
				} else if logins.Load() != 1 {
					t.Fatal("unexpected authentication")
				}
			case "cancel":
				app.WaitUntil(wait, func() bool { return second.Load() })
				w.Press("取消切换")
				app.WaitUntil(wait, func() bool { return c.sessions[path] == nil })
				check("a")
			default:
				w.WaitFor("text:访客", wait)
				w.WaitFor("id:切换认证域", wait)
				if scenario == "temporary" {
					check("")
				} else {
					check("b")
					if c.file.VPN.ATrust.AuthDomain != "b" {
						t.Fatal("stale editor")
					}
				}
			}
			app.Post(func() { c.stop(path) })
			app.WaitUntil(wait, func() bool { return c.sessions[path] == nil })
		})
	}
}

func TestDomainPanel(t *testing.T) {
	app, c := startOverview(t)
	w := app.Surface("title:UnEasyConnect")
	path := filepath.Join(c.dir, "远程接入.yaml")
	done := make(chan struct{})
	close(done)
	app.Post(func() {
		c.sessions[path] = &connection{state: "已连接", gateway: "vpn.example.com", protocol: "aTrust", connectedAt: c.app.Now(), cancel: func() {}, done: done,
			domains: &client.DomainState{Labels: []string{"正式员工", "外包人员"}, Remember: true},
			tunnel:  client.TunnelInfo{Interface: "utun8", IP: netip.MustParseAddr("10.20.0.8"), DNS: []netip.Addr{netip.MustParseAddr("10.20.0.1")}}}
		c.updateStatus()
	})
	w.WaitFor("id:切换认证域", time.Second)
	if nsgotest.Target() != "" {
		w.Screenshot("atrust-domain")
	}
	app.Post(func() { c.sessions[path].domains.ReadOnly = true; c.updateStatus() })
	w.WaitForGone("id:切换认证域", time.Second)
	w.Find("text:正式员工")
	app.Post(func() { c.sessions[path].domains = nil; c.updateStatus() })
	w.WaitForGone("text:正式员工", time.Second)
	app.Post(func() { delete(c.sessions, path) })
}
