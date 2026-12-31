package main

import (
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"uneasyconnect/internal/client"
	"uneasyconnect/internal/testenv"
)

func TestMain(m *testing.M) { nsgotest.MainFunc(func() int { return testenv.WithDataDir(m.Run) }) }

func TestAbout(t *testing.T) {
	opts := []nsgotest.Option{nsgotest.Storage(map[string]string{})}
	if nsgotest.Target() == "" {
		opts = append(opts, nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	}
	dir := t.TempDir()
	app := nsgotest.StartApp(t, func(cx *core.Scope) { start(cx, dir) }, opts...)
	app.Surface("title:UnEasyConnect").Press("id:更多操作")
	app.ChoosePopup("关于 UnEasyConnect")
	about := app.Surface("title:关于 UnEasyConnect")
	about.Find("text:版本 " + currentVersion())
	about.Find("text:github.com/NemoAlex/UnEasyConnect")
	about.Find("text:检查更新")
	if nsgotest.Target() != "" {
		about.Screenshot("about")
		return
	}
	about.Press("github.com/NemoAlex/UnEasyConnect")
	if urls := app.OpenedURLs; len(urls) != 1 || urls[0] != "https://github.com/NemoAlex/UnEasyConnect" {
		t.Fatalf("opened URLs = %v", urls)
	}
	about.Key("escape")
	if requests := about.Window(); len(requests) == 0 || requests[len(requests)-1].Action != nsgotest.WindowClose {
		t.Fatalf("Escape did not close About: %v", requests)
	}
}

func TestTraySettings(t *testing.T) {
	opts := []nsgotest.Option{nsgotest.Storage(map[string]string{})}
	if nsgotest.Target() == "" {
		opts = append(opts, nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	}
	dir := t.TempDir()
	app := nsgotest.StartApp(t, func(cx *core.Scope) { start(cx, dir) }, opts...)
	window := app.Surface("title:UnEasyConnect")
	window.Press("id:添加配置")
	window.Type("id:配置名称", "sample")
	window.Press("确定")
	path := filepath.Join(dir, "sample.yaml")
	window.Type("id:VPN 服务器地址", "https://vpn.example.com")
	window.Type("id:用户名", "demo")
	window.Type("id:密码", "example")
	window.Press("保存配置")
	window.Find("text:配置已保存")
	saved, err := client.OpenProfile(path)
	if err != nil || saved.VPN.Username != "demo" || saved.VPN.Password != "example" {
		t.Fatal("saved profile did not round-trip", err)
	}
	if saved.Network.Mode != "tun" || saved.Network.SocksListen != "" {
		t.Fatalf("new profile mode = %q, socks_listen = %q, want tun without a SOCKS listener", saved.Network.Mode, saved.Network.SocksListen)
	}
	if nsgotest.Target() != "" {
		window.Screenshot("gateway")
	}
	if verify := saved.Connection.TLS.Verify; verify != nil && !*verify {
		t.Fatal("new profiles must verify gateway certificates")
	}
	if window.Find("id:自动重连").Bounds().Origin.Y >= window.Find("高级设置").Bounds().Origin.Y {
		t.Fatal("advanced settings should follow automatic reconnect")
	}
	checkAdvancedHeight := func() {
		t.Helper()
		if h := window.Find("高级设置").Bounds().Size.Height; h != 40 {
			t.Fatalf("advanced settings trigger height = %v, want 40", h)
		}
	}
	checkAdvancedHeight()
	window.Press("高级设置")
	checkAdvancedHeight()
	ignoreY := window.Find("id:忽略 VPN 服务器证书错误").Bounds().Origin.Y
	pinY := window.Find("id:VPN 服务器证书指纹1").Bounds().Origin.Y
	caY := window.Find("id:CA 证书路径").Bounds().Origin.Y
	if ignoreY >= pinY || pinY >= caY {
		t.Fatalf("expected ignore switch above fingerprint above CA, got y = %v, %v, %v", ignoreY, pinY, caY)
	}
	window.Type("id:VPN 服务器证书指纹1", strings.Repeat("af", 32))
	window.Find("text:有未保存的修改")
	if window.Enabled("id:CA 证书路径") || !window.Enabled("id:忽略 VPN 服务器证书错误") {
		t.Fatal("fingerprint should disable only the CA field")
	}
	window.Press("保存配置")
	saved, err = client.OpenProfile(path)
	if err != nil || saved.Connection.TLS.Fingerprint != strings.Repeat("af", 32) {
		t.Fatal("fingerprint did not round-trip", err)
	}
	window.Press("id:忽略 VPN 服务器证书错误")
	if window.Enabled("id:VPN 服务器证书指纹1") || window.Enabled("id:CA 证书路径") {
		t.Fatal("ignoring errors should disable both verification fields")
	}
	if nsgotest.Target() != "" {
		window.Screenshot("gateway-disabled")
	}
	window.Press("保存配置")
	saved, err = client.OpenProfile(path)
	if err != nil || saved.Connection.TLS.Fingerprint != "" {
		t.Fatal("ignored fingerprint persisted", err)
	}
	window.Press("id:忽略 VPN 服务器证书错误")
	if !window.Enabled("id:VPN 服务器证书指纹1") || window.Enabled("id:CA 证书路径") {
		t.Fatal("switching back should restore the fingerprint")
	}
	window.Clear("id:VPN 服务器证书指纹1")
	server := httptest.NewTLSServer(nil)
	defer server.Close()
	if err := os.WriteFile(filepath.Join(dir, "office.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	window.Type("id:CA 证书路径", "office.pem")
	for _, wantVerify := range []bool{false, true} {
		window.Press("id:忽略 VPN 服务器证书错误")
		if window.Enabled("id:CA 证书路径") != wantVerify {
			t.Fatalf("expected CA field enabled = %t", wantVerify)
		}
		if !window.Enabled("id:客户端证书") || !window.Enabled("id:证书私钥") {
			t.Fatal("gateway verification must not disable client authentication")
		}
		window.Press("保存配置")
		saved, err = client.OpenProfile(path)
		if err != nil {
			t.Fatal(err)
		}
		if saved.Connection.TLS.CA != "office.pem" {
			t.Fatal("gateway verification toggle lost CA path")
		}
		if verify := saved.Connection.TLS.Verify; verify == nil || *verify != wantVerify {
			t.Fatalf("expected gateway certificate verification = %t", wantVerify)
		}
	}
	window.Press("id:配置更多操作")
	app.ChoosePopup("重命名…")
	window.Clear("id:配置名称")
	window.Type("id:配置名称", "office")
	window.Press("确定")
	window.Press("office")
	stepWidths := func() [4]core.Points {
		return [4]core.Points{
			window.Find("本机接入").Bounds().Size.Width,
			window.Find("分流规则").Bounds().Size.Width,
			window.Find("连接方式").Bounds().Size.Width,
			window.Find("VPN 服务器").Bounds().Size.Width,
		}
	}
	before := stepWidths()
	for i := 1; i < len(before); i++ {
		if d := before[i] - before[0]; d < -1 || d > 1 {
			t.Fatalf("flow step widths differ: %v", before)
		}
	}
	window.Press("aTrust")
	window.Find("text:认证域")
	if after := stepWidths(); after != before {
		t.Fatalf("flow step widths changed across protocols: %v -> %v", before, after)
	}
	if nsgotest.Target() != "" {
		window.Screenshot("atrust-default")
	}
	window.Press("浏览器登录")
	window.Find("text:CAS")
	if nsgotest.Target() != "" {
		window.Screenshot("atrust-browser")
	}
	window.Press("常规")
	window.Type("id:用户名", "demo")
	window.Type("id:密码", "example")
	window.Press("本机接入")
	window.Find("text:连接时按系统提示临时授权。最后一个 TUN 连接断开后，辅助进程自动退出。")
	if nsgotest.Target() != "" {
		window.Screenshot("access-default")
	}
	window.Press("SOCKS5独立端口")
	window.Find("text:本地监听地址")
	window.Press("系统TUN")
	window.Press("分流规则")
	window.Find("text:路由模式")
	window.Press("自定义")
	window.Find("text:包含网段")
	window.Press("VPN 服务器下发")
	if nsgotest.Target() != "" {
		window.Screenshot("routing-default")
	}
	window.Press("连接方式")
	window.Find(`text:"秒"`)
	window.Find("text:留空时使用 15 秒。")
	if nsgotest.Target() != "" {
		window.Screenshot("outbound-default")
	}
	window.Clear("id:连接超时")
	window.Type("id:连接超时", "30")
	window.Press("SOCKS5 代理")
	window.Type("id:代理主机", "127.0.0.1")
	window.Type("id:代理用户名", "demo")
	window.Type("id:代理密码", "p@ss")
	window.Press("保存配置")
	window.Find("text:配置已保存")
	saved, err = client.OpenProfile(path)
	if err != nil || saved.Connection.Timeout != "30s" || !saved.Connection.UseProxy || saved.Connection.ProxyURL != "socks5h://demo:p%40ss@127.0.0.1:1080" {
		t.Fatal("proxy fields did not round-trip", err)
	}
	if nsgotest.Target() != "" {
		window.Screenshot("outbound")
	}
	window.Press("SSH 隧道")
	window.Type("id:SSH 主机", "exit-test")
	window.Press("高级设置")
	window.Type("id:SSH 配置文件", "~/.ssh/config")
	window.Press("保存配置")
	saved, err = client.OpenProfile(path)
	if err != nil || saved.Connection.Transport != "ssh" || saved.Connection.SSH.Host != "exit-test" || saved.Connection.SSH.ConfigFile != "~/.ssh/config" || saved.Connection.UseProxy || saved.Connection.ProxyURL != "" {
		t.Fatal("ssh profile", err)
	}
	window.Press("直连")
	window.Press("保存配置")
	saved, err = client.OpenProfile(path)
	if err != nil || saved.Connection.UseProxy || saved.Connection.ProxyURL != "" {
		t.Fatal("direct mode retained proxy", err)
	}
	window.Press("VPN 服务器")
	if !window.Enabled("连接") {
		t.Fatal("saved profile cannot connect")
	}
	for _, label := range []string{"内网资源", "断开连接"} {
		if window.Exists("text:" + label) {
			t.Fatalf("配置窗口不应显示 %q", label)
		}
	}
	if !window.Close() {
		t.Fatal("window did not close")
	}
	app.ClickTray("index:0", core.MouseButtonLeft)
	app.Surface("title:UnEasyConnect").Press("全部日志")
	logs := app.Surface("title:会话日志")
	logs.Find("text:暂无会话记录")
	logs.Close()
	app.ClickTray("index:0", core.MouseButtonLeft)
	app.Surface("title:UnEasyConnect").Press("配置")
	app.Surface("title:UnEasyConnect").Find("text:保存配置")
}

func TestDeleteRunningProfile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "office.yaml")
	data := []byte("vpn: {protocol: easyconnect, server: 'https://vpn.example.com', username: demo, password: demo}\nnetwork: {mode: socks, socks_listen: '127.0.0.1:1081'}\n")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	var c *controller
	opts := []nsgotest.Option{nsgotest.Storage(map[string]string{})}
	if nsgotest.Target() == "" {
		opts = append(opts, nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	}
	app := nsgotest.StartApp(t, func(cx *core.Scope) {
		c = start(cx, dir)
	}, opts...)
	w := app.Surface("title:UnEasyConnect")
	w.Press("配置")
	for _, failure := range []error{errors.New("cleanup failed"), nil} {
		ctx, cancel := context.WithCancel(context.Background())
		app.Post(func() { c.sessions[path] = &connection{cancel: cancel, state: "已连接"}; c.updateStatus() })
		app.WaitUntil(time.Second, func() bool { return c.status.Get() == "已连接 1 个 VPN" })
		w.Press("id:配置更多操作")
		app.ChoosePopup("删除…")
		w.Press("取消")
		if ctx.Err() != nil {
			t.Fatal("cancel stopped the session")
		}
		w.Press("id:配置更多操作")
		app.ChoosePopup("删除…")
		w.Press("断开并删除")
		if ctx.Err() == nil {
			t.Fatal("session still running")
		}
		if _, err := os.Stat(path); err != nil {
			t.Fatal("deleted before cleanup", err)
		}
		app.Post(func() { c.finished(path, failure) })
		app.WaitUntil(time.Second, func() bool { return !c.active() })
		_, err := os.Stat(path)
		if failure != nil && err != nil {
			t.Fatal("deleted on failed cleanup", err)
		}
		if failure == nil && !os.IsNotExist(err) {
			t.Fatal("file still exists after successful cleanup")
		}
	}
}

func TestProxyForm(t *testing.T) {
	for _, raw := range []string{"", "socks5://proxy.example:1080", "socks5h://user%40org:a%3Ab%23c@[::1]:8888"} {
		p := readProxy(raw)
		value, err := p.encode()
		if err != nil || value != raw {
			t.Errorf("proxy round-trip failed for scheme %s: %v", p.scheme, err)
		}
	}
	for _, raw := range []string{"socks5://proxy.example:0", "socks5://proxy.example:65536", "socks5://user@proxy.example:1234", "socks5://proxy.example:1080/path"} {
		if _, err := readProxy(raw).encode(); err == nil {
			t.Error("accepted malformed proxy")
		}
	}
}

func TestTimeoutSeconds(t *testing.T) {
	for raw, want := range map[string]string{"": "15", "15s": "15", "500ms": "0.5", "1m": "60", "1m0.25s": "60.25", "1ns": "0.000000001"} {
		if got := timeoutSeconds(raw); got != want {
			t.Errorf("%q: got %s, want %s", raw, got, want)
		}
	}
}

func TestIndependentConnections(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "first.yaml"), filepath.Join(dir, "second.yaml")
	for _, path := range []string{a, b} {
		if err := os.WriteFile(path, []byte("vpn: {protocol: easyconnect, server: 'https://vpn.example.com', username: demo, password: demo}\nnetwork: {mode: socks, socks_listen: '127.0.0.1:0'}\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	opts := []nsgotest.Option{nsgotest.Storage(map[string]string{})}
	if nsgotest.Target() == "" {
		opts = append(opts, nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	}
	first, cancel1 := context.WithCancel(t.Context())
	second, cancel2 := context.WithCancel(t.Context())
	defer cancel1()
	defer cancel2()
	var c *controller
	app := nsgotest.StartApp(t, func(cx *core.Scope) {
		c = start(cx, dir)
		done := make(chan struct{})
		close(done)
		c.sessions[a] = &connection{state: "已连接", wasReady: true, listen: "127.0.0.1:51234", cancel: cancel1, done: done}
		c.sessions[b] = &connection{state: "已连接", wasReady: true, listen: "127.0.0.1:51235", cancel: cancel2, done: done}
		c.updateStatus()
		c.log(a, "first session")
		c.log(b, "second session")
	}, opts...)
	w := app.Surface("title:UnEasyConnect")
	w.Find("text:127.0.0.1:51234")
	if nsgotest.Target() != "" {
		w.Screenshot("multi")
	}
	w.Press("second")
	w.Find("text:127.0.0.1:51235 · 复制")
	w.Press("断开连接")
	app.WaitUntil(time.Second, func() bool { return second.Err() != nil })
	if first.Err() != nil {
		t.Fatal("stopped unrelated connection")
	}
	// Request deletion while disconnection is already in progress. The
	// remaining connected count stays at one, even if cleanup fails.
	w.Press("id:配置更多操作")
	app.ChoosePopup("删除…")
	w.Press("断开并删除")
	app.WaitUntil(time.Second, func() bool { return c.pendingDelete == b })
	app.Post(func() { c.finished(b, errors.New("cleanup failed")) })
	app.WaitUntil(time.Second, func() bool { return c.status.Get() == "已连接 1 个 VPN" && !c.locked() })
	w.Press("id:配置更多操作")
	app.ChoosePopup("删除…")
	w.Press("取消")
	app.ClickTray("index:0", core.MouseButtonLeft)
	w.Press("全部断开")
	app.WaitUntil(time.Second, func() bool { return first.Err() != nil })
	app.Post(func() { c.finished(a, nil) })
	app.WaitUntil(time.Second, func() bool { return !c.active() })
	if !strings.HasSuffix(c.history[a], "连接结束 · 主动断开 ==========") || !strings.HasSuffix(c.history[b], "连接结束 · 断开时出错 ==========") {
		t.Fatal(c.logs.GetUntracked())
	}
}

func TestSessionLogsFollowLatest(t *testing.T) {
	dir := t.TempDir()
	var c *controller
	opts := []nsgotest.Option{nsgotest.Storage(map[string]string{})}
	if nsgotest.Target() == "" {
		opts = append(opts, nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	}
	app := nsgotest.StartApp(t, func(cx *core.Scope) {
		c = start(cx, dir)
		for i := 0; i < 50; i++ {
			c.log("office.yaml", fmt.Sprintf("line %d", i))
		}
		c.openLogs()
		c.showLogs("office.yaml")
	}, opts...)
	all := app.Surface("title:会话日志")
	office := app.Surface("title:会话日志 · office")
	checkBottom := func() {
		t.Helper()
		app.Advance(50 * time.Millisecond)
		for _, window := range []*nsgotest.Surface{all, office} {
			view := window.Find("id:session-logs")
			if len(view.Children) != 1 || view.Children[0].Props.Selectable != core.SelectableOn {
				t.Fatal("session log text must be selectable for copying")
			}
			if end := view.Content.Height - view.Frame.Size.Height; end <= 0 || view.Offset.Y != end {
				t.Fatalf("scroll offset %v, want %v", view.Offset.Y, end)
			}
		}
	}
	checkBottom()
	app.Post(func() {
		for i := 50; i < 100; i++ {
			c.log("office.yaml", fmt.Sprintf("line %d", i))
		}
	})
	checkBottom()
	office.ScrollTo("id:session-logs", core.Point{})
	app.Post(func() { c.log("office.yaml", "line 100") })
	checkBottom()
	for _, log := range []string{c.logs.GetUntracked(), c.history["office.yaml"]} {
		lines := strings.Split(log, "\n")
		if len(lines) != 100 || !strings.HasSuffix(lines[0], "line 1") || !strings.HasSuffix(lines[99], "line 100") {
			t.Fatalf("unexpected log order: %q", log)
		}
	}
	office.ScrollTo("id:session-logs", core.Point{})
	app.Post(func() { c.log("other.yaml", "other session") })
	app.Advance(50 * time.Millisecond)
	if office.Find("id:session-logs").Offset.Y != 0 {
		t.Fatal("another session moved the office log")
	}
}

func TestOverviewTunnel(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("uses simulated tunnel")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "office.yaml")
	if err := os.WriteFile(path, []byte("vpn: {protocol: easyconnect, server: 'https://vpn.example.com', username: demo, password: demo}\nnetwork: {mode: tun}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var c *controller
	app := nsgotest.StartApp(t, func(cx *core.Scope) {
		c = start(cx, dir)
		c.sessions[path] = &connection{state: "已连接", connectedAt: cx.Now().Add(-time.Hour), cancel: func() {}}
		c.updateStatus()
	}, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	app.ClickTray("index:0", core.MouseButtonLeft)
	w := app.Surface("title:UnEasyConnect")
	info := client.TunnelInfo{Interface: "utun8", IP: netip.MustParseAddr("10.1.1.2"), DNS: []netip.Addr{netip.MustParseAddr("10.1.1.53")}, Routes: []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16")}}
	c.manager.OnProfile(path, "topsec", "https://vpn.example.com:8443/")
	c.manager.OnTunnel(path, info)
	if len(w.Query("text:TopSAP")) != 2 {
		t.Fatalf("expected TopSAP in both sidebar and overview, got %d", len(w.Query("text:TopSAP")))
	}
	w.Find("text:vpn.example.com:8443")
	w.Find("text:01:00:00")
	app.Advance(time.Second)
	w.Find("text:01:00:01")
	if w.Exists("text:10.1.0.0/16") {
		t.Fatal("single route visible before expansion")
	}
	w.Press("展开全部")
	for _, v := range []string{"utun8", "10.1.1.2", "10.1.1.53", "系统路由", "10.1.0.0/16"} {
		w.Find(`text:"` + v + `"`)
	}
	if got := w.Find("id:系统路由数量").Text; got != "1" {
		t.Fatalf("route count = %q, want 1", got)
	}
	info.Routes = append(info.Routes, netip.MustParsePrefix("10.2.1.5/32"))
	c.manager.OnTunnel(path, info)
	if got := w.Find("id:系统路由数量").Text; got != "2" {
		t.Fatalf("route count = %q, want 2", got)
	}
	w.Find("text:10.2.1.5/32")
	w.Press("收起")
	for i := 1; i <= 5; i++ {
		info.Routes = append(info.Routes, netip.MustParsePrefix(fmt.Sprintf("10.9.0.%d/32", i)))
	}
	c.manager.OnTunnel(path, info)
	if w.Exists("text:10.9.0.5/32") {
		t.Fatal("route preview did not collapse")
	}
	w.Press("展开全部")
	w.Find("text:10.9.0.5/32")
	w.Press("收起")
	if w.Exists("text:10.9.0.5/32") {
		t.Fatal("route preview did not collapse again")
	}
	w.Press("断开连接")
	w.Find("id:content >> text:正在断开")
	w.Find(`text:"utun8"`)
	// Uptime freezes while disconnecting and during the fade-out.
	app.Advance(2 * time.Second)
	w.Find("text:01:00:01")
	app.Post(func() { c.finished(path, nil) })
	w.Find("id:content >> text:已断开")
	w.Find(`text:"utun8"`)
	w.WaitForGone("text:utun8", 2*time.Second)
}

func TestCompactOverviewFitsThreeTunnels(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("simulated window geometry")
	}
	dir := t.TempDir()
	var c *controller
	app := nsgotest.StartApp(t, func(cx *core.Scope) {
		c = start(cx, dir)
		for i := 1; i <= 3; i++ {
			path := filepath.Join(dir, fmt.Sprintf("office-%d.yaml", i))
			c.paths = append(c.paths, path)
			s := &connection{expanded: true, state: "已连接", protocol: "EasyConnect", gateway: "vpn.example.com:10443", connectedAt: cx.Now(), cancel: func() {}}
			s.tunnel = client.TunnelInfo{Interface: fmt.Sprintf("utun%d", i), IP: netip.MustParseAddr("10.1.1.2"), DNS: []netip.Addr{netip.MustParseAddr("10.1.1.53")}}
			for j := 1; j <= 6; j++ {
				s.tunnel.Routes = append(s.tunnel.Routes, netip.MustParsePrefix(fmt.Sprintf("10.%d.0.%d/32", i, j)))
			}
			c.sessions[path] = s
		}
		c.redraw()
		c.updateStatus()
	}, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	w := app.Surface("title:UnEasyConnect")
	if got := c.status.Get(); got != "已连接 3 个 VPN" {
		t.Fatalf("status = %q, want 已连接 3 个 VPN", got)
	}
	last := w.Find("text:10.3.0.6/32")
	bottom := last.Frame.Size.Height
	for v := last; v != nil; v = v.Parent {
		bottom += v.Frame.Origin.Y
	}
	t.Logf("last route ends at %v", bottom)
	if bottom > 680 {
		t.Fatal("third tunnel extends below the initial window")
	}
}
