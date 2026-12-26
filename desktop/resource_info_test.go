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
	items = append(items, resourceinfo.Entry{Name: "内部主页", Group: "信息部", Type: "WebVPN", Address: "portal.example", Reason: "需要 WebVPN 门户"})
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
	win.Press("下一页")
	win.Find("text:内部主页")
	win.Find("text:不可用 · 需要 WebVPN 门户")
	win.Type("id:搜索资源", "信息部")
	win.Find("text:portal.example")
	if win.Exists("text:办公系统 31") {
		t.Fatal("incorrect group filter")
	}
	main.Press("断开连接")
	app.WaitUntil(time.Second, func() bool { return s.resourceWindow == nil && s.resources == nil })
	if main.Exists("text:资源信息") {
		t.Fatal("stale resource button")
	}
	app.Post(func() { delete(c.sessions, path); c.updateStatus() })
}

func TestResourceButtonBesideRoutes(t *testing.T) {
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
		top := w.Find("text:" + info.Routes[1].String()).Parent.Bounds()
		bottom := w.Find("text:" + info.Routes[3].String()).Parent.Bounds()
		action := w.Find("text:资源信息").Parent.Bounds()
		center := action.Origin.Y + action.Size.Height/2
		if action.Origin.X < top.Origin.X+top.Size.Width || center < top.Origin.Y || center > bottom.Origin.Y+bottom.Size.Height {
			t.Fatalf("button not beside both route rows at width %v: %v %v %v", width, top, bottom, action)
		}
	}
	w.Press("资源信息")
	app.Surface("title:资源信息 · 远程接入").Find("text:网关未下发可显示的资源")
	w.Press("断开连接")
	w.WaitForGone("text:资源信息", time.Second)
	app.Post(func() { delete(c.sessions, path); c.updateStatus() })
}
