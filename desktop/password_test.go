package main

import (
	"crypto/rand"
	"crypto/rsa"
	"fmt"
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

func TestDesktopPasswordChange(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("uses in-process gateway")
	}
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []string{"save", "cancel", "close", "disconnect", "conflict", "reject"} {
		t.Run(scenario, func(t *testing.T) {
			var logins, posts atomic.Int32
			gateway := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/por/login_auth.csp":
					fmt.Fprintf(w, "<Auth><TwfID>initial</TwfID><RSA_ENCRYPT_KEY>%x</RSA_ENCRYPT_KEY></Auth>", key.N)
				case "/por/login_psw.csp":
					if logins.Add(1) == 1 {
						fmt.Fprint(w, "<Auth><ErrorCode>1</ErrorCode><Result>0</Result><pwpErrorCode>417</pwpErrorCode><TwfID>pending</TwfID></Auth>")
					} else {
						// A failed re-login must not discard a confirmed change or submit twice.
						fmt.Fprint(w, "<Auth><Result>0</Result></Auth>")
					}
				case "/por/perinfo.csp":
					fmt.Fprint(w, "<Auth><ErrorCode>1</ErrorCode><FLAG_CHG_PSW>1</FLAG_CHG_PSW><MINLEN>6</MINLEN><PWD_MSG>含数字</PWD_MSG><CSRF_RAND_CODE>nonce</CSRF_RAND_CODE></Auth>")
				case "/por/changepwd.csp":
					posts.Add(1)
					if r.FormValue("newpsw") != "New+123!" || r.FormValue("pripsw") != "Old+123!" {
						t.Error("wrong change request")
					}
					if scenario == "reject" {
						fmt.Fprint(w, "<Auth><ErrorCode>20248</ErrorCode></Auth>")
					} else {
						fmt.Fprint(w, "<Auth><ErrorCode>1</ErrorCode></Auth>")
					}
				default:
					t.Error("unexpected request", r.URL.Path)
				}
			}))
			defer gateway.Close()
			dir := t.TempDir()
			path := filepath.Join(dir, "office.yaml")
			data := fmt.Sprintf("vpn: {protocol: easyconnect, server: '%s', username: demo, password: 'Old+123!'}\nconnection: {tls: {verify: false}}\nnetwork: {mode: socks, socks_listen: '127.0.0.1:0'}\n", gateway.URL)
			if err := os.WriteFile(path, []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
			var c *controller
			app := nsgotest.StartApp(t, func(cx *core.Scope) { c = start(cx, dir); c.connect(path) }, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
			app.WaitUntil(3*time.Second, func() bool { return c.sessions[path] != nil && c.sessions[path].state == "等待修改密码" })
			win := app.Surface("title:修改密码 · office")
			first, confirm := win.Find("id:新密码"), win.Find("id:确认新密码")
			if !first.Focused || confirm.Focused || !first.Input.Masked || !confirm.Input.Masked {
				t.Fatal("expected two masked fields with focus on the new password")
			}
			want := "Old+123!"
			var wantPosts int32
			wantLogins := int32(1)
			switch scenario {
			case "cancel":
				win.Press("取消")
			case "close":
				win.Close()
			case "disconnect":
				app.Post(func() { c.stop(path) })
			default:
				win.Type("id:新密码", "Old+123!")
				win.Press("修改并保存")
				win.Find("text:新密码不能与原密码相同")
				win.Clear("id:新密码")
				win.Type("id:新密码", "abc")
				win.Press("修改并保存")
				win.Find("text:新密码至少需要 6 个字符")
				win.Clear("id:新密码")
				win.Type("id:新密码", "New+123!")
				win.Type("id:确认新密码", "other")
				win.Press("修改并保存")
				win.Find("text:两次输入的密码不一致")
				win.Clear("id:确认新密码")
				win.Type("id:确认新密码", "New+123!")
				if scenario == "conflict" {
					if err := os.WriteFile(path, []byte(data+"# external\n"), 0600); err != nil {
						t.Fatal(err)
					}
				}
				win.Press("修改并保存")
				wantPosts = 1
				if scenario != "reject" {
					wantLogins = 2
				}
				if scenario == "save" {
					want = "New+123!"
				}
			}
			app.WaitUntil(3*time.Second, func() bool { return !c.active() })
			file, err := client.OpenProfile(path)
			if err != nil || file.VPN.Password != want || c.file.VPN.Password != want {
				t.Fatal("saved profile or editor password incorrect", err)
			}
			if logins.Load() != wantLogins || posts.Load() != wantPosts {
				t.Fatalf("logins=%d changes=%d", logins.Load(), posts.Load())
			}
			if strings.Contains(c.history[path], "New+123!") || strings.Contains(c.history[path], "Old+123!") {
				t.Fatal("logged credentials")
			}
			if scenario == "reject" && !strings.HasSuffix(c.history[path], "连接结束 · 连接失败 ==========") {
				t.Fatal("missing final marker after authentication failure")
			}
			switch scenario {
			case "conflict", "reject":
				if c.openWindows != 2 {
					t.Fatalf("expected main window and one error dialog, got %d windows", c.openWindows)
				}
				alert := app.Surface("title:连接提示 · office")
				if scenario == "conflict" {
					alert.Find("text:请手动更新配置中的密码")
					alert.Press("显示详细日志")
					app.Surface("title:会话日志 · office").Find("text:连接期间配置文件已被修改")
					app.WaitUntil(time.Second, func() bool { return c.errorWindows[path] == nil && c.openWindows == 2 })
				} else {
					alert.Find("text:连接失败")
					alert.Press("关闭")
					app.WaitUntil(time.Second, func() bool { return c.openWindows == 1 })
				}
			case "cancel", "close", "disconnect":
				if c.openWindows != 1 {
					t.Fatal("unexpected window after cancellation")
				}
			}
		})
	}
}
