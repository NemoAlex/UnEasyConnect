package main

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"

	"uneasyconnect/internal/client"
)

func TestAccessModeOrder(t *testing.T) {
	for shared, want := range map[bool]string{
		true:  "tun,系统TUN,unified_socks,SOCKS5共享端口,socks,SOCKS5独立端口",
		false: "tun,系统TUN,socks,SOCKS5独立端口",
	} {
		if got := strings.Join(accessModes(shared), ","); got != want {
			t.Fatalf("access modes with shared=%t: %s", shared, got)
		}
	}
}

func TestAccessModeHints(t *testing.T) {
	dir := t.TempDir()
	app := nsgotest.StartApp(t, func(cx *core.Scope) { start(cx, dir) },
		nsgotest.Storage(map[string]string{}),
		nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	w := app.Surface("title:UnEasyConnect")
	check := func() {
		t.Helper()
		w.Press("系统TUN")
		w.Find("text:应用无需设置代理，系统按分流规则将流量转给 VPN。需要管理员授权。")
		w.Press("SOCKS5共享端口")
		w.Find("text:多个VPN共用一个端口，根据分流规则，自动分发流量。仅支持TCP。")
		w.Press("SOCKS5独立端口")
		w.Find("text:每个VPN单独监听一个端口。支持TCP和UDP。")
	}
	w.Press("id:添加配置")
	w.Type("id:配置名称", "office")
	check()
	w.Press("确定")
	w.Press("本机接入")
	check()
}

func TestUnifiedATrustCAS(t *testing.T) {
	dir := t.TempDir()
	var c *controller
	a := nsgotest.StartApp(t, func(cx *core.Scope) { c = start(cx, dir) }, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	w := a.Surface("title:UnEasyConnect")
	w.Press("id:添加配置")
	w.Type("id:配置名称", "review")
	w.Press("aTrust")
	w.Press("SOCKS5共享端口")
	w.Press("确定")
	w.Type("id:VPN 服务器地址", "https://vpn.example")
	w.Press("浏览器登录")
	w.Press("本机接入")
	if c.file.Network.Mode != "socks" || w.Exists("SOCKS5共享端口") {
		t.Fatal("CAS cannot use the unified gateway")
	}
	w.Press("保存配置")
	if c.dirty {
		t.Errorf("save failed: %s", c.notice.GetUntracked())
	}
}
func TestExternalModeLabel(t *testing.T) {
	t.Setenv("UEC_REVIEW_MODE", "unified_socks")
	file := t.TempDir() + "/profile.yaml"
	if err := os.WriteFile(file, []byte("vpn: {protocol: atrust, server: 'https://vpn.example', username: demo, password: example}\nnetwork: {mode: {env: UEC_REVIEW_MODE}}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	f, err := client.OpenProfile(file)
	if err != nil {
		t.Fatal(err)
	}
	conn := new(connection)
	m := sessionState{sessions: map[string]*connection{file: conn}}
	event := client.ConnectionEvent{Path: file, Protocol: "atrust", Mode: "unified_socks", Ready: true, Listen: "127.0.0.1:17890"}
	if !m.applyEvent(conn, event, time.Now()) {
		t.Fatal("event dropped")
	}
	label := summarizeProfile(f).listLabel(conn)
	event.Ready = false
	if !m.applyEvent(conn, event, time.Now()) || conn.listen != "" || conn.state != "重连中" {
		t.Fatal("stale listener")
	}
	m.sessions[file] = new(connection)
	if m.applyEvent(conn, event, time.Now()) {
		t.Fatal("stale connection updated")
	}
	t.Logf("mode not available in the unresolved profile, label=%q", label)
	if !strings.Contains(label, "SOCKS5共享端口") {
		t.Error("runtime mode missing from UI event")
	}
}

func TestEditorPreservesExternalMode(t *testing.T) {
	var editor editorState
	editor.file.VPN.Protocol = "atrust"
	editor.file.VPN.ATrust = &client.ATrustOptions{}
	editor.file.Network.Mode = "unified_socks"
	editor.file.Sources = client.Sources{"network.mode": {Env: "EXTERNAL_MODE"}}
	editor.switchMethod("password", "cas")
	if editor.file.Sources["network.mode"].Env != "EXTERNAL_MODE" || editor.file.Network.Mode != "unified_socks" {
		t.Fatal("external mode was rewritten")
	}
}

func TestExternalProtocolEditor(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("in-process editor")
	}
	dir := t.TempDir()
	path := dir + "/demo.yaml"
	data := "vpn: {protocol: {env: UEC_PROTOCOL}, server: 'https://vpn.example', username: demo, password: demo}\n" +
		"connection: {tls: {verify: {env: UEC_VERIFY}}}\nnetwork: {mode: socks, socks_listen: '127.0.0.1:1081'}\n"
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	var c *controller
	a := nsgotest.StartApp(t, func(cx *core.Scope) { c = start(cx, dir) }, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	w := a.Surface("title:UnEasyConnect")
	w.Press("配置")
	w.Press("高级设置")
	if !w.Enabled("id:VPN 服务器证书指纹1") {
		t.Fatal("unresolved verification value disabled fingerprint editing")
	}
	pin := strings.Repeat("ab", 32)
	w.Type("id:VPN 服务器证书指纹1", pin)
	w.Press("本机接入")
	w.Press("SOCKS5共享端口")
	c.ensureAccessMode()
	if c.file.Network.Mode != "unified_socks" || w.Exists("id:本地监听地址") {
		t.Fatal("unknown protocol forced independent SOCKS")
	}
	w.Press("保存配置")
	w.Find("text:配置已保存")
	f, err := client.OpenProfile(path)
	if err != nil || f.Network.Mode != "unified_socks" || f.Sources["vpn.protocol"].Env != "UEC_PROTOCOL" || f.Sources["connection.tls.verify"].Env != "UEC_VERIFY" || f.Connection.TLS.Fingerprint != pin {
		t.Fatal("lost protocol binding, TLS settings or mode", err)
	}
}
