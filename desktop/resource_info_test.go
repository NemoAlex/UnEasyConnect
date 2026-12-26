package main

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/nsgotest"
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
	app.Post(func() { s.state = "已连接"; c.updateStatus() })
	main.WaitFor("text:资源信息", time.Second)
	main.Press("资源信息")
	win := app.Surface("title:资源信息 · 总部办公")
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
