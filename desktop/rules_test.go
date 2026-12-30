package main

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"uneasyconnect/internal/client"
)

func TestRoutingEditor(t *testing.T) {
	dir := t.TempDir()
	opts := []nsgotest.Option{nsgotest.Storage(map[string]string{})}
	if nsgotest.Target() == "" {
		opts = append(opts, nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	}
	app := nsgotest.StartApp(t, func(cx *core.Scope) { start(cx, dir) }, opts...)
	w := app.Surface("title:UnEasyConnect")
	shot := func(name string) {
		if nsgotest.Target() != "" {
			w.Screenshot("rules-" + name)
		}
	}
	w.Press("id:添加配置")
	w.Type("id:配置名称", "office")
	w.Press("确定")
	w.Type("id:VPN 服务器地址", "https://vpn.example.com")
	w.Type("id:用户名", "demo")
	w.Type("id:密码", "example")
	w.Press("本机接入")
	w.Press("系统TUN")
	w.Press("分流规则")
	save := func() client.ProfileFile {
		t.Helper()
		w.Press("保存配置")
		w.Find("text:配置已保存")
		f, e := client.OpenProfile(filepath.Join(dir, "office.yaml"))
		if e != nil {
			t.Fatal(e)
		}
		return f
	}
	w.Press("全局代理")
	w.Press("id:添加排除地址")
	w.Type("id:排除地址1", "192.168.0.0/16")
	w.Press("id:添加域名映射")
	w.Type("id:域名1", "app.example.com")
	w.Type("id:映射地址1", "10.20.0.8")
	f := save()
	if f.Network.Routes.Mode != "global" || f.Network.Hosts["app.example.com"] != "10.20.0.8" {
		t.Fatal("global settings")
	}
	shot("global")
	w.Press("id:删除域名映射1")
	w.Press("自定义")
	w.Type("id:包含网段1", "10.0.0.0/33")
	w.Press("保存配置")
	w.Find("text:包含网段「10.0.0.0/33」格式错误，请填写 IPv4 网段，例如 10.0.0.0/8")
	shot("invalid")
	w.Press("本机接入")
	w.Press("SOCKS5独立端口")
	if save().Network.Mode != "socks" {
		t.Fatal("hidden routes blocked save")
	}
	w.Press("系统TUN")
	w.Press("分流规则")
	w.Clear("id:包含网段1")
	w.Type("id:包含网段1", "10.0.0.0/8")
	w.Press("id:添加包含网段")
	w.Type("id:包含网段2", "172.16.0.0/12")
	shot("custom")
	w.Press("id:删除包含网段1")
	w.Press("手动")
	w.Type("id:DNS 服务器1", "10.20.0.53")
	w.Press("id:添加DNS 服务器")
	w.Type("id:DNS 服务器2", "10.20.0.54")
	w.Press("id:添加分域后缀")
	w.Type("id:分域后缀1", "corp.example")
	shot("dns")
	w.Press("id:删除DNS 服务器2")
	w.Press("禁用")
	w.Press("VPN 服务器下发")
	f = save()
	if len(f.Network.Hosts) != 0 || f.Network.Routes.Mode != "auto" || !slices.Equal(f.Network.Routes.Include, []string{"172.16.0.0/12"}) || !slices.Equal(f.Network.DNS.Servers, []string{"10.20.0.53"}) {
		t.Fatal("inactive settings", f.Network)
	}
	w.Press("自定义")
	w.Press("还原")
	w.Press("分流规则")
	w.Press("自定义")
	w.Press("手动")
	f = save()
	if f.Network.Routes.Mode != "manual" || f.Network.DNS.Mode != "manual" || !slices.Equal(f.Network.Routes.Exclude, []string{"192.168.0.0/16"}) {
		t.Fatal(f.Network)
	}
	w.Press("本机接入")
	w.Press("SOCKS5共享端口")
	w.Press("分流规则")
	w.Find("id:包含网段1")
	w.Find("id:排除地址1")
	w.Find("id:分域后缀1")
	f = save()
	if f.Network.Mode != "unified_socks" || f.Network.Routes.Mode != "manual" || !slices.Equal(f.Network.DNS.Domains, []string{"corp.example"}) {
		t.Fatal(f.Network)
	}
}

func TestListPaste(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("synthetic paste events")
	}
	dir := t.TempDir()
	app := nsgotest.StartApp(t, func(cx *core.Scope) { start(cx, dir) }, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	w := app.Surface("title:UnEasyConnect")
	w.Press("id:添加配置")
	w.Type("id:配置名称", "batch")
	w.Press("确定")
	w.Type("id:VPN 服务器地址", "https://vpn.example.com")
	w.Type("id:用户名", "demo")
	w.Type("id:密码", "example")
	w.Press("高级设置")
	first, second := strings.Repeat("af", 32), strings.Repeat("bc", 32)
	w.Paste("id:VPN 服务器证书指纹1", core.PasteEvent{Text: first + "，" + second})
	w.Find("id:VPN 服务器证书指纹2")
	w.Press("本机接入")
	w.Press("系统TUN")
	w.Press("分流规则")
	w.Press("自定义")
	w.Paste("id:包含网段1", core.PasteEvent{Text: "10.0.0.0/8,172.16.0.0/12"})
	w.Find("id:包含网段2")
	w.Press("手动")
	w.Paste("id:DNS 服务器1", core.PasteEvent{Text: "10.0.0.53\n10.0.0.54"})
	w.Find("id:DNS 服务器2")
	w.Press("id:添加分域后缀")
	w.Paste("id:分域后缀1", core.PasteEvent{Text: "internal.example，corp.example"})
	w.Find("id:分域后缀2")
	w.Press("id:添加域名映射")
	w.Paste("id:域名1", core.PasteEvent{Text: "a.example=10.0.0.1,b.example=10.0.0.2"})
	w.Find("id:映射地址2")
	w.Press("保存配置")
	w.Find("text:配置已保存")
	f, err := client.OpenProfile(filepath.Join(dir, "batch.yaml"))
	if err != nil || len(f.Network.Routes.Include) != 2 || len(f.Network.DNS.Domains) != 2 || len(f.Network.DNS.Servers) != 2 || len(f.Network.Hosts) != 2 || f.Connection.TLS.Fingerprint != first+","+second {
		t.Fatal("batch settings", err)
	}
}

func TestEditorKeepsScroll(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("in-process scroll offsets")
	}
	dir := t.TempDir()
	a := nsgotest.StartApp(t, func(cx *core.Scope) { start(cx, dir) }, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	w := a.Surface("title:UnEasyConnect")
	w.Press("id:添加配置")
	w.Type("id:配置名称", "demo")
	w.Press("确定")
	w.Press("高级设置")
	const scroll = "id:配置滚动区"
	for _, id := range []string{"手动指定硬件特征码", "忽略 VPN 服务器证书错误", "自动重连", "忽略 VPN 服务器证书错误", "添加 VPN 服务器证书指纹", "删除 VPN 服务器证书指纹2", "手动指定硬件特征码"} {
		w.ScrollTo(scroll, core.Point{Y: 150})
		w.ScrollIntoView("id:" + id)
		before := w.Find(scroll).Offset.Y
		w.Press("id:" + id)
		after := w.Find(scroll).Offset.Y
		if before <= 0 || after != before {
			t.Fatalf("%s scroll offset %v -> %v", id, before, after)
		}
	}
	w.Press("本机接入")
	if w.Find(scroll).Offset.Y != 0 {
		t.Fatal("new tab inherited scroll offset")
	}
}

func TestTopSAPFromUnifiedSocksSavesWithoutOpeningAccessTab(t *testing.T) {
	dir := t.TempDir()
	opts := []nsgotest.Option{nsgotest.Storage(map[string]string{})}
	if nsgotest.Target() == "" {
		opts = append(opts, nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	}
	app := nsgotest.StartApp(t, func(cx *core.Scope) { start(cx, dir) }, opts...)
	w := app.Surface("title:UnEasyConnect")
	w.Press("id:添加配置")
	w.Type("id:配置名称", "office")
	w.Press("SOCKS5共享端口")
	w.Press("确定")
	w.Type("id:VPN 服务器地址", "https://vpn.example.com")
	w.Type("id:用户名", "demo")
	w.Type("id:密码", "example")
	w.Press("TopSAP")
	w.Press("保存配置")

	f, err := client.OpenProfile(filepath.Join(dir, "office.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	n := f.Network
	if f.VPN.Protocol != "topsec" || n.Mode != "socks" || n.SocksListen != "127.0.0.1:1081" || n.DNS.Mode != "auto" {
		t.Fatalf("protocol=%q mode=%q listen=%q dns=%q", f.VPN.Protocol, n.Mode, n.SocksListen, n.DNS.Mode)
	}
}

func TestProtocolSwitchPreservesSocksListen(t *testing.T) {
	for _, external := range []bool{false, true} {
		var c controller
		c.file.VPN.Protocol = "easyconnect"
		c.file.Network.Mode = "unified_socks"
		want := "127.0.0.1:12345"
		if external {
			c.file.Sources = client.Sources{"network.socks_listen": {}}
			want = ""
		}
		c.file.Network.SocksListen = want
		c.switchProtocol("topsec")
		if got := c.file.Network.SocksListen; got != want || c.external("network.socks_listen") != external {
			t.Fatalf("external=%v listen=%q, want %q", external, got, want)
		}
	}
}
