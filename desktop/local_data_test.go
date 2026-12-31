package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
)

func TestLocalDataDialog(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("simulated desktop")
	}
	const id = "00112233445566778899aabbccddeeff"
	dir := t.TempDir()
	path := filepath.Join(dir, "office.yaml")
	const yaml = "vpn: {protocol: atrust, server: 'https://vpn.example.com', username: demo, password: secret}\nnetwork: {mode: socks}\n"
	for file, data := range map[string]string{path: yaml, path + ".atrust-device-id": id} {
		if err := os.WriteFile(file, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var c *controller
	app := nsgotest.StartApp(t, func(cx *core.Scope) { c = start(cx, dir) }, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	if _, err := os.Stat(path + ".atrust-device-id"); !os.IsNotExist(err) {
		t.Fatal("legacy ID not migrated at startup")
	}
	info, err := c.manager.LocalData(path)
	if err != nil {
		t.Fatal(err)
	}
	raw := `{"version":1,"atrust_device_id":"` + id + `","atrust_cookies":{"binding":"test","entries":[{"name":"theme","domain":"vpn.example.com","path":"/","value":"sensitive-cookie","persistent":true,"expires":"2099-01-01T00:00:00Z","secure":true,"http_only":true}]}}`
	if err := os.WriteFile(info.Path, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	w := app.Surface("title:UnEasyConnect")
	w.Press("配置")
	w.Press("id:本地存储数据")
	w.Find("text:" + id)
	showFile := w.Find("显示文件").Bounds().Origin
	closeButton := w.Find("关闭").Bounds().Origin
	if showFile.Y != closeButton.Y || showFile.X >= closeButton.X || w.Exists("刷新") {
		t.Fatal("expected Show File beside Close and no refresh action")
	}
	w.Press("id:复制aTrust设备ID")
	if app.Clipboard != id {
		t.Fatal("device ID not copied")
	}
	w.Press("查看详情")
	w.Find("text:theme")
	if strings.Contains(w.Dump(), "sensitive-cookie") {
		t.Fatal("plaintext cookie shown")
	}
	w.Press("id:清除Cookie")
	w.Press("取消")
	w.Find("text:theme")
	w.Press("id:清除Cookie")
	w.Press("确认清除")
	w.Find("text:" + id)
	if w.Exists("text:theme") {
		t.Fatal("cookie not cleared")
	}
	w.Press("关闭")
	app.Post(func() { c.sessions[path] = &connection{state: "正在连接", cancel: func() {}}; c.updateStatus() })
	app.WaitUntil(time.Second, func() bool { return c.sessions[path] != nil })
	w.Press("id:配置更多操作")
	app.ChoosePopup("本地存储数据…")
	if w.Enabled("清除全部") || w.Enabled("id:清除aTrust设备ID") {
		t.Fatal("reset available while connecting")
	}
	app.Post(func() { delete(c.sessions, path); c.updateStatus() })
	app.WaitUntil(time.Second, func() bool { return c.sessions[path] == nil })
	w.Press("清除全部")
	w.Press("确认清除")
	if w.Exists("text:"+id) || w.Enabled("清除全部") || w.Exists("显示文件") {
		t.Fatal("stale device or file action")
	}
	if _, err := os.Stat(info.Path); !os.IsNotExist(err) {
		t.Fatal("data still present", err)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != yaml || c.dirty {
		t.Fatal("YAML changed", err)
	}
}
