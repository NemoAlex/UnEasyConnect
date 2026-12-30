package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"uneasyconnect/internal/client"
)

func checkProfileRows(t *testing.T, w *nsgotest.Surface, panel string, names ...string) {
	t.Helper()
	var previous core.Points
	for i, name := range names {
		y := w.Find("id:" + panel + " >> text:" + name).Bounds().Origin.Y
		if i > 0 && y <= previous {
			t.Fatalf("%s: expected %s below %s, got y = %v and %v", panel, name, names[i-1], y, previous)
		}
		previous = y
	}
}

func TestProfileSortMenu(t *testing.T) {
	dir := t.TempDir()
	for i, name := range []string{"北京10", "上海", "北京2"} {
		path := filepath.Join(dir, name+".yaml")
		data := "vpn: {protocol: easyconnect, server: 'https://vpn.example.com', username: demo, password: demo}\nnetwork: {mode: tun}\n"
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		stamp := time.Unix(1700000000+int64(i), 0)
		if err := os.Chtimes(path, stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}
	opts := []nsgotest.Option{nsgotest.Storage(map[string]string{})}
	if nsgotest.Target() == "" {
		opts = append(opts, nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	}
	app := nsgotest.StartApp(t, func(cx *core.Scope) { start(cx, dir) }, opts...)
	w := app.Surface("title:UnEasyConnect")
	check := func(names ...string) {
		t.Helper()
		checkProfileRows(t, w, "sidebar-panel", names...)
		checkProfileRows(t, w, "content", names...)
	}
	choose := func(current, next string) {
		t.Helper()
		w.Press("id:配置排序")
		if len(app.PopupMenu) != 3 {
			t.Fatalf("unexpected sorting menu: %+v", app.PopupMenu)
		}
		for _, item := range app.PopupMenu {
			if !item.Radio || item.Checked != (item.Label == current) {
				t.Fatalf("expected %s selected, got %+v", current, item)
			}
		}
		app.ChoosePopup(next)
	}
	check("北京2", "上海", "北京10")
	choose("最近优先", "按名称")
	check("北京2", "北京10", "上海")
	if nsgotest.Target() != "" {
		w.Screenshot("profile-sort")
	}
	w.Press("id:上海的更多操作")
	app.ChoosePopup("重命名…")
	w.Clear("id:配置名称")
	w.Type("id:配置名称", "安徽")
	w.Press("确定")
	check("安徽", "北京2", "北京10")
	choose("按名称", "按添加顺序")
	check("北京10", "安徽", "北京2")
	w.Press("id:切换搜索")
	w.Type("id:搜索配置", "北京")
	choose("按添加顺序", "最近优先")
	checkProfileRows(t, w, "sidebar-panel", "北京2", "北京10")
	if w.Exists("id:sidebar-panel >> text:安徽") {
		t.Fatal("sorting cleared the search filter")
	}
	checkProfileRows(t, w, "content", "北京2", "安徽", "北京10")
	w.Press("id:切换搜索")
	w.Press("id:sidebar-panel >> 北京10")
	w.Clear("id:用户名")
	w.Type("id:用户名", "unsaved")
	choose("最近优先", "按名称")
	checkProfileRows(t, w, "sidebar-panel", "安徽", "北京2", "北京10")
	w.Find("id:content-header >> text:北京10")
	if got := w.Find("id:用户名").Text; got != "unsaved" {
		t.Fatalf("sorting changed the current draft: %q", got)
	}
}

func TestProfileOrderHistory(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("simulated sessions and restart")
	}
	dir := t.TempDir()
	storage := map[string]string{}
	var c *controller
	launch := func() *nsgotest.App {
		return nsgotest.StartApp(t, func(cx *core.Scope) { c = start(cx, dir) },
			nsgotest.Storage(storage), nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	}
	app := launch()
	w := app.Surface("title:UnEasyConnect")
	source := filepath.Join(t.TempDir(), "总部.yaml")
	data := "vpn: {protocol: easyconnect, server: 'https://vpn.example.com', username: demo, password: demo}\nnetwork: {mode: tun}\n"
	if err := os.WriteFile(source, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	app.Post(func() { c.importFile(source) })
	w.Press("id:配置更多操作")
	app.ChoosePopup("创建副本…")
	w.Clear("id:配置名称")
	w.Type("id:配置名称", "研发")
	w.Press("确定")
	w.Press("连接概览")
	checkProfileRows(t, w, "sidebar-panel", "研发", "总部")
	path := filepath.Join(dir, "总部.yaml")
	s := &connection{state: "连接中"}
	ready := client.ConnectionEvent{Path: path, Ready: true}
	app.Post(func() {
		c.sessions[path] = s
		c.handleConnectionEvent(s, client.ConnectionEvent{Path: path})
		c.handleConnectionEvent(&connection{}, ready)
	})
	checkProfileRows(t, w, "sidebar-panel", "研发", "总部")
	checkProfileRows(t, w, "content", "总部", "研发")
	app.Post(func() { c.handleConnectionEvent(s, ready) })
	checkProfileRows(t, w, "sidebar-panel", "总部", "研发")
	other := filepath.Join(dir, "研发.yaml")
	app.Post(func() {
		c.sessions[other] = &connection{state: "连接中"}
		c.handleConnectionEvent(c.sessions[other], client.ConnectionEvent{Path: other, Ready: true})
	})
	checkProfileRows(t, w, "content", "研发", "总部")
	w.Press("id:配置排序")
	app.ChoosePopup("按名称")
	app.Post(func() {
		c.handleConnectionEvent(s, client.ConnectionEvent{Path: path})
		c.handleConnectionEvent(s, ready)
	})
	checkProfileRows(t, w, "sidebar-panel", "研发", "总部")
	checkProfileRows(t, w, "content", "研发", "总部")
	w.Press("id:配置排序")
	app.ChoosePopup("最近优先")
	checkProfileRows(t, w, "content", "总部", "研发")
	app.Post(func() {
		c.finished(path, nil)
		c.finished(other, nil)
	})
	checkProfileRows(t, w, "content", "总部", "研发")
	w.Press("id:添加配置")
	w.Type("id:配置名称", "外出")
	w.Press("确定")
	checkProfileRows(t, w, "sidebar-panel", "外出", "总部", "研发")
	w.Type("id:VPN 服务器地址", "https://vpn.example.com")
	w.Type("id:用户名", "demo")
	w.Type("id:密码", "demo")
	w.Press("保存配置")
	w.Find("text:配置已保存")
	w.Press("id:配置排序")
	app.ChoosePopup("按添加顺序")
	checkProfileRows(t, w, "sidebar-panel", "总部", "研发", "外出")
	for _, key := range app.Storage().Keys() {
		storage[key], _ = app.Storage().GetItem(key)
	}
	if err := os.Chtimes(path, time.Now(), time.Now()); err != nil {
		t.Fatal(err)
	}
	app = launch()
	w = app.Surface("title:UnEasyConnect")
	checkProfileRows(t, w, "content", "总部", "研发", "外出")
	w.Press("id:配置排序")
	app.ChoosePopup("最近优先")
	checkProfileRows(t, w, "content", "外出", "总部", "研发")
	app.Post(func() {
		c.remove(path)
		c.importFile(source)
	})
	checkProfileRows(t, w, "sidebar-panel", "总部", "外出", "研发")
	w.Press("id:配置排序")
	app.ChoosePopup("按添加顺序")
	checkProfileRows(t, w, "sidebar-panel", "研发", "外出", "总部")
}
