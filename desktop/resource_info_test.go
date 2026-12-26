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
	items = append(items,
		resourceinfo.Entry{Name: "内部主页", Group: "信息部", Type: "WebVPN", Address: "portal.example", Reason: "需要 WebVPN 门户"},
		resourceinfo.Entry{Name: "网页办公", Group: "信息部", Type: "TCP", Address: "office.example", Port: "8443", BrowserURL: target},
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
	proxy := main.Find("text:本地代理").Parent.Bounds()
	action := main.Find("text:资源信息").Parent.Bounds()
	if action.Origin.X < proxy.Origin.X+proxy.Size.Width || action.Origin.Y+action.Size.Height <= proxy.Origin.Y {
		t.Fatal("expected resource button beside proxy details")
	}
	main.Press("资源信息")
	win := app.Surface("title:资源信息 · 总部办公")
	if win.Exists("text:仅显示网关下发的资源信息") {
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
	main.Press("断开连接")
	app.WaitUntil(time.Second, func() bool { return s.resourceWindow == nil && s.resources == nil })
	if main.Exists("text:资源信息") {
		t.Fatal("stale resource button")
	}
	app.Post(func() { delete(c.sessions, path); c.updateStatus() })
}

func TestResourceButtonAfterOnlineTime(t *testing.T) {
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
		c.sessions[path] = &connection{state: "已连接", tunnel: info, connectedAt: c.app.Now(), resources: []resourceinfo.Entry{}, cancel: func() {}}
		c.updateStatus()
	})
	w.WaitFor("text:资源信息", time.Second)
	for _, width := range []core.Points{940, 1020} {
		w.Resize(width, 550)
		clock := w.Find("text:在线时长").Parent.Bounds()
		action := w.Find("text:资源信息").Parent.Bounds()
		routes := w.Find("text:系统路由").Bounds()
		center := action.Origin.Y + action.Size.Height/2
		if action.Origin.X < clock.Origin.X+clock.Size.Width+12 || center < clock.Origin.Y || center > clock.Origin.Y+clock.Size.Height ||
			action.Origin.Y+action.Size.Height > routes.Origin.Y || action.Origin.X+action.Size.Width > width {
			t.Fatalf("expected a separate resource column after the clock at width %v: %v %v %v", width, clock, action, routes)
		}
	}
	w.Resize(940, 550)
	info.DNS = []netip.Addr{netip.MustParseAddr("192.168.120.253"), netip.MustParseAddr("192.168.120.254")}
	c.manager.OnTunnel(path, info)
	w.WaitFor("text:192.168.120.254", time.Second)
	dns := w.Find("text:192.168.120.254").Bounds()
	clock := w.Find("text:在线时长").Parent.Bounds()
	action := w.Find("text:资源信息").Parent.Bounds()
	if dns.Origin.X+dns.Size.Width > clock.Origin.X || clock.Origin.X+clock.Size.Width >= action.Origin.X {
		t.Fatalf("overlapping DNS, clock and resource button: %v %v %v", dns, clock, action)
	}
	w.Press("资源信息")
	app.Surface("title:资源信息 · 远程接入").Find("text:网关未下发可显示的资源")
	w.Press("断开连接")
	w.WaitForGone("text:资源信息", time.Second)
	app.Post(func() { delete(c.sessions, path); c.updateStatus() })
}
