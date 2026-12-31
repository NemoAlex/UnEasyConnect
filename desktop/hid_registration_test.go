package main

import (
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
)

func TestDesktopCaptchaAndHID(t *testing.T) {
	testDesktopHID(t, false)
}

func TestDesktopSilentHIDEnrollment(t *testing.T) {
	testDesktopHID(t, true)
}

func testDesktopHID(t *testing.T, autoEnroll bool) {
	t.Helper()
	if nsgotest.Target() != "" {
		t.Skip("uses in-process gateway")
	}
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	var submissions, passwords, logouts atomic.Int32
	var opening atomic.Bool
	release := make(chan struct{})
	const session = "test-session-123"
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/por/login_auth.csp":
			fmt.Fprintf(w, "<Auth><TwfID>initial</TwfID><RSA_ENCRYPT_KEY>%x</RSA_ENCRYPT_KEY>", key.N)
			if !autoEnroll {
				fmt.Fprint(w, "<RndImg>1</RndImg>")
			}
			fmt.Fprint(w, "</Auth>")
		case "/por/rand_code.csp":
			w.Write(appIcon)
		case "/por/login_psw.csp":
			passwords.Add(1)
			if !autoEnroll && r.FormValue("svpn_rand_code") != "ABCD" {
				t.Error("missing captcha")
			}
			fmt.Fprint(w, "<Auth><TwfID>s1</TwfID><NextAuth>4</NextAuth></Auth>")
		case "/por/hardid.csp":
			fmt.Fprint(w, "<Auth><ErrorCode>1</ErrorCode><Result>0</Result><TwfID>s2</TwfID></Auth>")
		case "/por/login_hid.csp":
			fmt.Fprint(w, "<Auth><ErrorCode>20046</ErrorCode><TwfID>s3</TwfID></Auth>")
		case "/por/submithid.csp":
			submissions.Add(1)
			if autoEnroll {
				fmt.Fprint(w, "<Auth><ErrorCode>1</ErrorCode><Result>9</Result><TwfID>"+session+"</TwfID></Auth>")
			} else {
				fmt.Fprint(w, "<Auth><ErrorCode>20200</ErrorCode></Auth>")
			}
		case "/por/conf.csp":
			if r.Header.Get("Cookie") != "TWFID="+session {
				t.Error("missing enrollment session")
			}
			// Hold the handshake open while inspecting the desktop windows.
			opening.Store(true)
			select {
			case <-r.Context().Done():
			case <-release:
			}
		case "/por/logout.csp":
			if !autoEnroll || r.Method != "POST" || r.Header.Get("Cookie") != "TWFID="+session {
				t.Error("unexpected logout")
			}
			logouts.Add(1)
			fmt.Fprint(w, "<Auth><ErrorCode>1</ErrorCode></Auth>")
		case "/por/rclist.csp":
			fmt.Fprint(w, "<Resource><Rcs/></Resource>")
		default:
			t.Error("unexpected request", r.URL.Path)
		}
	}))
	defer gateway.Close()
	defer close(release)
	dir := t.TempDir()
	path := filepath.Join(dir, "demo.yaml")
	var c *controller
	app := nsgotest.StartApp(t, func(cx *core.Scope) { c = start(cx, dir) }, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	w := app.Surface("title:UnEasyConnect")
	w.Press("id:添加配置")
	w.Type("id:配置名称", "demo")
	w.Press("SOCKS5独立端口") // Keep the simulated login independent of system TUN authorization.
	w.Press("确定")
	w.Type("id:VPN 服务器地址", gateway.URL)
	w.Press("高级设置")
	w.Press("id:忽略 VPN 服务器证书错误")
	w.Type("id:用户名", "demo")
	w.Type("id:密码", "secret")
	w.Press("id:手动指定硬件特征码")
	w.Type("id:硬件特征码", strings.Repeat("a", 32))
	w.Type("id:MAC 地址", "02:00:00:00:00:01")
	w.Type("id:主机名", "laptop")
	w.Press("保存配置")
	w.Press("连接")
	if autoEnroll {
		app.WaitUntil(4*time.Second, opening.Load)
		if passwords.Load() != 1 || submissions.Load() != 1 || c.openWindows != 1 || len(c.errorWindows) != 0 || strings.Contains(c.history[path], "设备登记") {
			t.Fatalf("passwords=%d submissions=%d windows=%d log=%s", passwords.Load(), submissions.Load(), c.openWindows, c.history[path])
		}
		app.WaitUntil(2*time.Second, func() bool { return w.Enabled("断开连接") })
		w.Press("断开连接")
		app.WaitUntil(3*time.Second, func() bool { return c.sessions[path] == nil })
		if logouts.Load() != 1 {
			t.Fatal("expected one logout on disconnect")
		}
		return
	}
	app.WaitUntil(3*time.Second, func() bool { return c.sessions[path] != nil && c.sessions[path].state == "等待验证" })
	prompt := app.Surface("title:图形验证码 · demo")
	prompt.Type("id:图形验证码", "ABCD")
	prompt.Press("验证")
	app.WaitUntil(3*time.Second, func() bool { return c.sessions[path] == nil })
	if submissions.Load() != 1 || c.openWindows != 1 || !strings.Contains(c.history[path], "等待管理员审批") || strings.Contains(c.history[path], "ABCD") {
		t.Fatal(c.history[path])
	}
	for _, log := range []string{c.history[path], c.logs.GetUntracked()} {
		if !strings.Contains(log, "[demo] ========== 开始连接 ==========") || !strings.HasSuffix(log, "连接结束 · 设备登记 ==========") {
			t.Fatal(log)
		}
	}
	w.WaitFor(`label:"连接"`, 2*time.Second)
	w.Press("连接")
	app.WaitUntil(3*time.Second, func() bool { return c.sessions[path] != nil && c.sessions[path].state == "等待验证" })
	app.WaitUntil(2*time.Second, func() bool { return w.Enabled("断开连接") })
	w.Press("断开连接")
	app.WaitUntil(3*time.Second, func() bool { return c.sessions[path] == nil && c.openWindows == 1 })
	for _, log := range []string{c.history[path], c.logs.GetUntracked()} {
		if strings.Count(log, "开始连接") != 2 || strings.Count(log, "连接结束") != 2 || !strings.HasSuffix(log, "连接结束 · 已取消连接 ==========") {
			t.Fatal(log)
		}
	}
}
