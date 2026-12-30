package main

import (
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"testing"

	"uneasyconnect/internal/client"
)

func TestSSHProtocolDraft(t *testing.T) {
	var c editorState
	c.file.VPN.Protocol = "easyconnect"
	c.file.VPN.Password = "original"
	c.file.VPN.Server = "https://vpn.example.com"
	c.file.Network.Mode = "tun"
	c.file.Connection.SSH = client.SSHOptions{Host: "upstream", Password: "separate"}
	c.file.Connection.Transport = "ssh"
	c.file.Sources = client.Sources{"vpn.username": {Env: "USER"}}
	c.proxy.mode = "ssh"
	c.switchProtocol("ssh")
	if c.file.VPN.Server != "" || c.file.VPN.Password != "" || len(c.file.Sources) != 0 || c.file.Connection.SSH.Host != "" || c.file.Network.Routes.Mode != "manual" || !c.canSelectUnified() {
		t.Fatal("leaked VPN configuration")
	}
	c.file.VPN.Server = "lab"
	c.file.VPN.Username = "tester"
	c.rulesDraft.include = []string{"*.lab.invalid:443"}
	c.switchProtocol("easyconnect")
	if c.file.VPN.Password != "original" || c.file.VPN.Server != "https://vpn.example.com" || c.file.Connection.SSH.Password != "separate" || c.file.Sources["vpn.username"].Env != "USER" {
		t.Fatal("lost VPN configuration")
	}
	c.switchProtocol("ssh")
	if c.file.VPN.Server != "lab" || len(c.rulesDraft.include) != 1 {
		t.Fatal("lost SSH configuration")
	}
}

func TestSSHProfileEditor(t *testing.T) {
	dir := t.TempDir()
	var c *controller
	a := nsgotest.StartApp(t, func(cx *core.Scope) { c = start(cx, dir) }, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSWindows, Idiom: core.IdiomDesktop}))
	w := a.Surface("title:UnEasyConnect")
	w.Press("id:添加配置")
	w.Type("id:配置名称", "ssh-test")
	w.Press("SSH 隧道")
	w.Press("SOCKS5共享端口")
	w.Press("确定")
	w.Type("id:SSH 主机", "office")
	w.Type("id:SSH 端口", "2222")
	w.Type("id:SSH 用户名", "test")
	w.Press("高级设置")
	w.Type("id:SSH 私钥文件", "~/.ssh/id_ed25519")
	w.Press("分流规则")
	w.Type("id:包含目标1", "*.lab.example:443")
	w.Press("保存配置")
	if c.dirty {
		t.Fatal(c.notice.GetUntracked())
	}
	saved, err := client.OpenProfile(c.path)
	if err != nil {
		t.Fatal(err)
	}
	if saved.VPN.Protocol != "ssh" || saved.VPN.Server != "office" || saved.VPN.Username != "test" || saved.Connection.SSH.Port != "2222" || saved.Connection.SSH.IdentityFile != "~/.ssh/id_ed25519" || saved.Network.Mode != "unified_socks" || saved.Network.Routes.Include[0] != "*.lab.example:443" {
		t.Fatal("incomplete SSH profile")
	}
}
