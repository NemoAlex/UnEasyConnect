package main

import (
	"fmt"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"uneasyconnect/internal/client"
)

func startOverview(t *testing.T) (*nsgotest.App, *controller) {
	t.Helper()
	dir := t.TempDir()
	for _, p := range []struct{ name, protocol, network string }{
		{"总部办公", "easyconnect", "mode: socks, socks_listen: '127.0.0.1:1081'"},
		{"远程接入", "atrust", "mode: tun"},
		{"研发环境", "topsec", "mode: tun"},
	} {
		data := fmt.Sprintf("vpn: {protocol: %s, server: 'https://vpn.example.com', username: demo, password: demo}\nnetwork: {%s}\n", p.protocol, p.network)
		if err := os.WriteFile(filepath.Join(dir, p.name+".yaml"), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	opts := []nsgotest.Option{nsgotest.Storage(map[string]string{})}
	if nsgotest.Target() == "" {
		opts = append(opts, nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	}
	var c *controller
	app := nsgotest.StartApp(t, func(cx *core.Scope) { c = start(cx, dir) }, opts...)
	return app, c
}

func TestOverviewProfileStates(t *testing.T) {
	app, c := startOverview(t)
	w := app.Surface("title:UnEasyConnect")
	checkIdle := func() {
		t.Helper()
		if len(w.Query("text:连接概览")) != 2 {
			t.Fatalf("expected 连接概览 in sidebar and header, got %d", len(w.Query("text:连接概览")))
		}
		for _, label := range []string{"EasyConnect · SOCKS5独立端口", "aTrust · 系统TUN", "TopSAP · 系统TUN"} {
			if len(w.Query("text:"+label)) != 2 {
				t.Fatalf("expected %q in sidebar and overview, got %d", label, len(w.Query("text:"+label)))
			}
		}
		if w.Exists("text:未连接 ·") || w.Exists("text:全部断开") {
			t.Fatal("idle overview shows a redundant group or disconnect action")
		}
	}
	checkIdle()
	if nsgotest.Target() != "" {
		w.Screenshot("overview-idle")
	}

	path := filepath.Join(c.dir, "总部办公.yaml")
	app.Post(func() {
		done := make(chan struct{})
		close(done)
		c.sessions[path] = &connection{
			state: "已连接", protocol: "EasyConnect", gateway: "vpn.example.com",
			listen: "127.0.0.1:1081", cancel: func() {}, done: done,
		}
		c.updateStatus()
	})
	w.WaitFor("id:content >> text:已连接", time.Second)
	w.Find("text:未连接 · 2")
	w.Find("text:全部断开")
	if nsgotest.Target() != "" {
		w.Screenshot("overview-mixed")
	} else {
		w.Press("id:总部办公的更多操作")
		if items := app.PopupMenu; len(items) != 6 || !items[0].Disabled || items[1].Disabled || items[2].Disabled {
			t.Fatalf("unexpected actions for active profile: %+v", items)
		}
		app.ChoosePopup("删除…")
		w.Find("text:断开并删除")
		w.Press("取消")
		w.Find("text:全部断开")
	}
	w.Press("全部断开")
	w.WaitFor("id:content >> text:正在断开", time.Second)
	app.Post(func() { c.finished(path, nil) })
	w.WaitForGone("text:全部断开", time.Second)
	w.Find("id:content >> text:已断开")
	w.WaitForGone("id:content >> text:已断开", 2*time.Second)
	checkIdle()
}

func TestDisconnectKeepsIdleProfileFocus(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("uses simulated keyboard focus")
	}
	app, c := startOverview(t)
	w := app.Surface("title:UnEasyConnect")
	path := filepath.Join(c.dir, "总部办公.yaml")
	app.Post(func() {
		c.sessions[path] = &connection{state: "已连接", cancel: func() {}}
		c.recordProfileActivity(path)
		c.updateStatus()
	})
	w.Find("text:全部断开")
	// The most recent session will return ahead of the first idle profile.
	firstIdle := c.orderedPaths.GetUntracked()[1]
	w.Focus("id:" + c.name(firstIdle) + "的更多操作")
	w.Key("tab")
	const buttons = "id:idle-profiles >> label:连接"
	if rows := w.Query(buttons); len(rows) != 2 || !rows[0].Focused {
		t.Fatal("expected focus on the first idle profile's connect button")
	}
	app.Post(func() { c.stop(path); c.finished(path, nil) })
	w.Find("id:content >> text:已断开")
	app.Advance(disconnectFadeDuration + disconnectCollapseDuration)
	if rows := w.Query(buttons); len(rows) != 3 || !rows[1].Focused {
		t.Fatal("focus did not follow the idle profile when the disconnected profile returned")
	}
}

func TestDisconnectAnimationsAcrossRefresh(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("uses simulated animation clock")
	}
	app, c := startOverview(t)
	w := app.Surface("title:UnEasyConnect")
	path := filepath.Join(c.dir, "总部办公.yaml")
	other := filepath.Join(c.dir, "远程接入.yaml")
	card := "id:session-card:" + path
	button := card + " >> label:断开连接"
	app.Post(func() {
		c.sessions[path] = &connection{state: "已连接", startedAt: c.app.Now(), cancel: func() {}}
		c.sessions[other] = &connection{state: "已连接", cancel: func() {}}
		c.updateStatus()
	})
	checkRefresh := func(selector string) {
		t.Helper()
		before := w.Animated(selector).Opacity
		c.manager.OnTunnel(other, client.TunnelInfo{Interface: "utun8"})
		after := w.Animated(selector).Opacity
		if before <= 0 || before >= 1 || math.Abs(float64(after-before)) > 0.001 {
			t.Errorf("%s opacity across refresh: %v → %v", selector, before, after)
		}
	}
	w.Find(button)
	app.Advance(disconnectGuardHold)
	if w.Enabled(button) || w.Animated(button).Opacity != 0 {
		t.Fatal("disconnect button visible or enabled during hold")
	}
	app.Advance(disconnectGuardFade / 2)
	checkRefresh(button)
	if w.Enabled(button) {
		t.Fatal("disconnect button enabled during fade-in")
	}
	app.Advance(disconnectGuardFade / 2)
	if !w.Enabled(button) || w.Animated(button).Opacity != 1 {
		t.Fatal("disconnect guard did not end on time")
	}
	app.Post(func() { c.stop(path); c.finished(path, nil) })
	w.Find("id:content >> text:已断开")
	app.Advance(disconnectFadeDuration / 2)
	checkRefresh(card)
	app.Advance(disconnectFadeDuration / 2)
	if w.Exists(card) {
		t.Fatal("refresh extended the card's fade-out")
	}
}

func TestProfileSummariesAcrossEdits(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("simulated editor")
	}
	app, c := startOverview(t)
	w := app.Surface("title:UnEasyConnect")
	w.Press("总部办公")
	other := filepath.Join(c.dir, "研发环境.yaml")
	changed := "vpn: {protocol: easyconnect, server: 'https://new.example.com', username: demo, password: demo}\nnetwork: {mode: tun}\n"
	if err := os.WriteFile(other, []byte(changed), 0600); err != nil {
		t.Fatal(err)
	}
	// Editing a draft should only change its own summary, without reopening
	// the unrelated file. Returning to the overview picks up external edits.
	w.Press("aTrust")
	w.Press("手机号短信")
	w.Find("id:sidebar-panel >> text:aTrust · SOCKS5独立端口")
	w.Find("id:sidebar-panel >> text:TopSAP · 系统TUN")
	w.Press("返回连接概览")
	w.Find("text:new.example.com")
	for _, label := range []string{"aTrust · SOCKS5独立端口", "EasyConnect · 系统TUN"} {
		if len(w.Query("text:"+label)) != 2 {
			t.Fatalf("sidebar and overview should both show %q", label)
		}
	}
	w.Press("总部办公")
	w.Press("还原")
	w.Find("id:sidebar-panel >> text:EasyConnect · SOCKS5独立端口")
	w.Press("研发环境")
	w.Find("id:sidebar-panel >> text:EasyConnect · SOCKS5独立端口")
	w.Find("id:content-header >> text:EasyConnect · 系统TUN")
}

func TestOverviewRouteLayout(t *testing.T) {
	app, c := startOverview(t)
	path := filepath.Join(c.dir, "远程接入.yaml")
	routes := []string{"10.20.14.64/31", "10.20.3.250/32", "10.20.5.166/32", "10.20.14.63/32", "10.20.2.0/24", "10.20.6.0/24", "10.20.10.0/24"}
	info := client.TunnelInfo{Interface: "utun8", IP: netip.MustParseAddr("10.0.0.2")}
	for _, route := range routes[:4] {
		info.Routes = append(info.Routes, netip.MustParsePrefix(route))
	}
	app.Post(func() {
		done := make(chan struct{})
		close(done)
		c.sessions[path] = &connection{
			state: "已连接", protocol: "aTrust", gateway: "vpn.example.com", tunnel: info,
			connectedAt: c.app.Now(), cancel: func() {}, done: done,
		}
		c.updateStatus()
	})
	w := app.Surface("title:UnEasyConnect")
	w.Find("text:系统路由")
	if got := w.Find("id:系统路由数量").Text; got != "4" {
		t.Fatalf("route count = %q, want 4", got)
	}
	checkColumn := func(indices ...int) {
		t.Helper()
		first := w.Find("text:" + routes[indices[0]]).Bounds()
		prevY := first.Origin.Y
		for _, i := range indices[1:] {
			b := w.Find("text:" + routes[i]).Bounds()
			if b.Origin.X != first.Origin.X {
				t.Fatalf("route %s column x = %v, want %v", routes[i], b.Origin.X, first.Origin.X)
			}
			if b.Origin.Y <= prevY {
				t.Fatalf("route %s y = %v should be below %v", routes[i], b.Origin.Y, prevY)
			}
			prevY = b.Origin.Y
		}
	}
	if w.Exists("text:" + routes[0]) {
		t.Fatal("routes visible before expansion")
	}
	w.Press("展开全部")
	checkColumn(0, 2)
	checkColumn(1, 3)
	if nsgotest.Target() != "" {
		w.Screenshot("overview-four-routes")
	}
	for _, route := range routes[4:] {
		info.Routes = append(info.Routes, netip.MustParsePrefix(route))
	}
	c.manager.OnTunnel(path, info)
	w.WaitFor("text:"+routes[6], time.Second)
	if got := w.Find("id:系统路由数量").Text; got != "7" {
		t.Fatalf("route count = %q, want 7", got)
	}
	checkColumn(0, 3)
	checkColumn(1, 4)
	checkColumn(2, 5)
	if nsgotest.Target() == "" {
		w.Press("复制路由")
		var got string
		app.Post(func() { c.app.ReadClipboard(func(s string) { got = s }) })
		app.Advance(50 * time.Millisecond)
		if got != strings.Join(routes, "\n") {
			t.Fatalf("copied routes = %q", got)
		}
	}
	w.Press("收起")
	if w.Exists("text:" + routes[0]) {
		t.Fatal("routes still visible")
	}
	w.Press("展开全部")
	checkColumn(0, 3, 6)
	checkColumn(1, 4)
	checkColumn(2, 5)
}

func TestOverviewProfileActions(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("simulated desktop")
	}
	app, c := startOverview(t)
	w := app.Surface("title:UnEasyConnect")
	original := c.path
	target := filepath.Join(c.dir, "远程接入.yaml")
	w.Press("id:远程接入的更多操作")
	app.ChoosePopup("重命名…")
	w.Clear("id:配置名称")
	w.Type("id:配置名称", "外出办公")
	w.Press("确定")
	if c.path != original || c.name(target) != "外出办公" {
		t.Fatal("rename changed the wrong profile")
	}
	w.Press("id:外出办公的更多操作")
	app.ChoosePopup("创建副本…")
	w.Press("确定")
	copyPath := filepath.Join(c.dir, "外出办公 副本.yaml")
	f, err := client.OpenProfile(copyPath)
	if err != nil || f.VPN.Protocol != "atrust" {
		t.Fatalf("unexpected duplicate: %v, %v", f.VPN.Protocol, err)
	}
	w.Press("id:更多操作")
	wantGlobal := []string{"导入 YAML…", gatewayDialog, "", "检查更新", aboutTitle, "", "退出应用"}
	if len(app.PopupMenu) != len(wantGlobal) {
		t.Fatalf("unexpected sidebar menu: %+v", app.PopupMenu)
	}
	for i, label := range wantGlobal {
		if item := app.PopupMenu[i]; item.Label != label || item.Separator != (label == "") {
			t.Fatalf("sidebar menu item %d = %+v, want %q", i, item, label)
		}
	}
	w.Press("id:配置更多操作")
	wantProfile := []string{"重命名…", "创建副本…", "本地存储数据…", "在文件管理器中显示", "", "删除…"}
	if len(app.PopupMenu) != len(wantProfile) {
		t.Fatalf("unexpected profile menu: %+v", app.PopupMenu)
	}
	for i, label := range wantProfile {
		if item := app.PopupMenu[i]; item.Label != label || item.Separator != (label == "") {
			t.Fatalf("profile menu item %d = %+v, want %q", i, item, label)
		}
	}
	app.ChoosePopup("创建副本…")
	w.Press("取消")
	w.Press("连接概览")
	if w.Exists("id:配置更多操作") {
		t.Fatal("selected profile menu button should hide on overview")
	}
	w.Press("id:切换搜索")
	headerY := w.Find("text:我的配置").Bounds().Origin.Y
	searchY := w.Find("id:搜索配置").Bounds().Origin.Y
	profileY := w.Find("研发环境").Bounds().Origin.Y
	if searchY <= headerY || searchY >= profileY {
		t.Fatalf("search box y = %v should sit between header (%v) and profiles (%v)", searchY, headerY, profileY)
	}
	w.Type("id:搜索配置", "研发")
	if len(w.Query("text:总部办公")) != 1 {
		t.Fatal("sidebar search did not filter out non-matching profile")
	}
	if len(w.Query("text:研发环境")) != 2 {
		t.Fatal("sidebar search hid matching profile")
	}
	w.Press("id:切换搜索")
	if w.Exists("id:搜索配置") || len(w.Query("text:总部办公")) != 2 {
		t.Fatal("closing sidebar search did not restore profiles")
	}
	w.Press("id:外出办公的更多操作")
	app.ChoosePopup("删除…")
	w.Press("取消")
	w.Press("id:外出办公的更多操作")
	app.ChoosePopup("删除…")
	w.Press("删除")
	if _, err := os.Stat(target); !os.IsNotExist(err) || c.path != copyPath || len(c.paths) != 3 {
		t.Fatal("delete did not remove only the requested profile")
	}
	for _, path := range []string{original, copyPath} {
		if _, err := os.Stat(path); err != nil {
			t.Fatal(err)
		}
	}
}

func TestConnectedRouteWarning(t *testing.T) {
	app, c := startOverview(t)
	path := filepath.Join(c.dir, "远程接入.yaml")
	const notice = "10.2.0.0/24 已由「总部办公」使用，访问该网段时将继续使用「总部办公」。\n192.0.2.1 正由其他 VPN 或网络工具使用，访问该地址时将不会经过当前 VPN。"
	app.Post(func() {
		done := make(chan struct{})
		close(done)
		c.sessions[path] = &connection{state: "已连接", routeNotice: notice, cancel: func() {}, done: done}
		c.updateStatus()
	})
	w := app.Surface("title:UnEasyConnect")
	w.WaitFor("text:"+notice, time.Second)
	w.Find("id:content >> text:已连接")
	if len(c.errorWindows) != 0 {
		t.Fatal("coexistence triggered a blocking error")
	}
	app.Post(func() { c.finished(path, nil) })
	w.WaitForGone("text:"+notice, 2*time.Second)
}
