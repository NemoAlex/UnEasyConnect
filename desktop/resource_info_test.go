package main

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"uneasyconnect/internal/client"
	"uneasyconnect/internal/resourceinfo"
)

func TestConnectedResourceInfo(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("uses in-process session")
	}
	app, c := startOverview(t)
	main := app.Surface("title:UnEasyConnect")
	path := filepath.Join(c.dir, "总部办公.yaml")
	s := &connection{state: "连接中", protocol: "EasyConnect", cancel: func() {}}
	var items []resourceinfo.Entry
	for i := 1; i <= 32; i++ {
		items = append(items, resourceinfo.Entry{Name: fmt.Sprintf("办公系统 %d", i), Group: "办公", Type: "L3", Address: "app.example", Port: "443"})
	}
	const target = "https://office.example:8443/index.html?lang=zh#/home"
	web := resourceinfo.Entry{Name: "网页办公", Group: "信息部", Type: "TCP", Address: "office.example", Port: "8443", BrowserURL: target}
	items = append(items,
		resourceinfo.Entry{Name: "内部主页", Group: "信息部", Type: "WebVPN", Address: "portal.example", Reason: "需要 WebVPN 门户"},
		web,
		resourceinfo.Entry{Name: "示例网页", Group: "信息部", Type: "TCP", Address: "example.com:443", Port: "443", BrowserURL: "https://example.com:443/"},
		resourceinfo.Entry{Name: "内网网站", Group: "信息部", Type: "TCP", Address: "web.example:80", Port: "80", BrowserURL: "http://web.example:80/home"},
	)
	app.Post(func() { c.sessions[path] = s; c.updateStatus() })
	c.manager.OnResources(path, items)
	app.WaitUntil(time.Second, func() bool { return s.resources != nil })
	if main.Exists("text:资源信息") {
		t.Fatal("resources visible before connected")
	}
	app.Post(func() {
		s.state = "已连接"
		s.listen = "127.0.0.1:1081"
		s.connectedAt = c.app.Now()
		c.updateStatus()
	})
	main.WaitFor("text:资源信息", time.Second)
	main.Find(`text:"办公系统 1"`)
	if main.Exists(`text:"办公系统 32"`) {
		t.Fatal("unbounded preview")
	}
	main.Press("显示更多")
	win := app.Surface("title:资源信息 · 总部办公")
	if win.Exists("text:仅显示 VPN 服务器下发的资源信息") {
		t.Fatal("unexpected resource panel explanation")
	}
	win.Find(`text:"办公系统 1"`)
	if !win.Exists("text:端口  443") {
		t.Fatal("missing non-web resource port")
	}
	win.Press("下一页")
	win.Find("text:内部主页")
	win.Find("text:不可用 · 需要 WebVPN 门户")
	win.Type("id:搜索资源", "信息部")
	win.Find("text:portal.example")
	win.Find(`text:"example.com"`)
	win.Find(`text:"web.example"`)
	if win.Exists("text:端口  ") {
		t.Fatal("web resources should not have a separate port line")
	}
	if win.Exists("text:办公系统 31") {
		t.Fatal("incorrect group filter")
	}
	if len(app.OpenedURLs) != 0 {
		t.Fatal("opening, paging or searching the catalog launched a browser")
	}
	win.Press("office.example:8443")
	if len(app.OpenedURLs) != 1 || app.OpenedURLs[0] != target {
		t.Fatal("click did not open the exact web resource")
	}
	if !main.Close() {
		t.Fatal("overview did not close")
	}
	app.WaitUntil(time.Second, func() bool { return s.resourceWindow == nil })
	app.ClickTray("index:0", core.MouseButtonLeft)
	main = app.Surface("title:UnEasyConnect")
	main.Press("显示更多")
	app.Surface("title:资源信息 · 总部办公").Find("id:搜索资源")
	// Keep a browser link in the preview as the session ends.
	c.manager.OnResources(path, []resourceinfo.Entry{web})
	main.WaitFor("label:网页办公", time.Second)
	if !main.Enabled("label:网页办公") {
		t.Fatal("connected resource link disabled")
	}
	main.Press("断开连接")
	app.WaitUntil(time.Second, func() bool { return s.resourceWindow == nil })
	if main.Enabled("label:网页办公") || main.Enabled("显示更多") {
		t.Error("resource actions still reachable by keyboard while disconnecting")
	}
	app.Post(func() { c.finished(path, nil) })
	main.Find("id:content >> text:已断开")
	if main.Enabled("label:网页办公") || main.Enabled("id:总部办公的更多操作") {
		t.Error("fading card still accepts keyboard actions")
	}
	main.WaitForGone("text:资源信息", 2*time.Second)
}

func TestResourcePanelBelowTelemetry(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("uses in-process session")
	}
	app, c := startOverview(t)
	w := app.Surface("title:UnEasyConnect")
	path := filepath.Join(c.dir, "远程接入.yaml")
	info := client.TunnelInfo{Interface: "utun6", IP: netip.MustParseAddr("192.0.2.10")}
	for i := 100; i < 104; i++ {
		info.Routes = append(info.Routes, netip.MustParsePrefix(fmt.Sprintf("192.168.123.%d/32", i)))
	}
	app.Post(func() {
		c.sessions[path] = &connection{state: "已连接", tunnel: info, connectedAt: c.app.Now(), cancel: func() {},
			resources: []resourceinfo.Entry{
				{Name: "门户", BrowserURL: "https://example.com/home?q=1#docs"},
				{Name: "数据库", Address: "db.example", Port: "3306"},
			},
		}
		c.updateStatus()
	})
	w.WaitFor("text:资源信息", time.Second)
	for _, width := range []core.Points{940, 1020} {
		w.Resize(width, 550)
		clock := w.Find("text:在线时长").Parent.Bounds()
		tile := w.Find("text:门户").Bounds()
		routes := w.Find("text:系统路由").Bounds()
		if tile.Origin.Y < clock.Origin.Y+clock.Size.Height || tile.Origin.Y+tile.Size.Height > routes.Origin.Y || tile.Origin.X+tile.Size.Width > width {
			t.Fatalf("resource outside panel at %v: %v %v %v", width, clock, tile, routes)
		}
	}
	w.Resize(940, 550)
	info.DNS = []netip.Addr{netip.MustParseAddr("192.168.120.253"), netip.MustParseAddr("192.168.120.254")}
	c.manager.OnTunnel(path, info)
	w.WaitFor("text:192.168.120.254", time.Second)
	dns := w.Find("text:192.168.120.254").Bounds()
	clock := w.Find("text:在线时长").Parent.Bounds()
	if dns.Origin.X+dns.Size.Width > clock.Origin.X {
		t.Fatal("overlapping DNS and clock")
	}
	if w.Find("text:门户").Parent.Props.SelectionArea || !w.Find("text:数据库").Parent.Props.SelectionArea {
		t.Fatal("only non-link resource tiles should be selectable")
	}
	w.Press("门户")
	if len(app.OpenedURLs) != 1 || app.OpenedURLs[0] != "https://example.com/home?q=1#docs" {
		t.Fatal("resource link")
	}
	w.Press("显示更多")
	app.Surface("title:资源信息 · 远程接入").Find("id:搜索资源")
	c.manager.OnResources(path, []resourceinfo.Entry{})
	w.WaitFor("text:VPN 服务器未下发可显示的资源", time.Second)
	w.Press("断开连接")
	app.WaitUntil(time.Second, func() bool { return c.sessions[path].resourceWindow == nil })
	w.Find("text:资源信息")
	app.Post(func() { c.finished(path, nil) })
	w.WaitForGone("text:资源信息", 2*time.Second)
}

func TestResourceTileCopy(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("uses simulated clipboard")
	}
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		return resourceTile(cx, resourceinfo.Entry{Name: "数据库", Address: "db.example", Port: "3306"})
	}, nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	app.SelectTextRange("id:资源单元", "text:数据库", 0, "text:db.example", 10)
	app.Key("mod+c")
	if app.Clipboard != "数据库\ndb.example" || len(app.OpenedURLs) != 0 {
		t.Fatalf("copied %q, opened %v", app.Clipboard, app.OpenedURLs)
	}
}
