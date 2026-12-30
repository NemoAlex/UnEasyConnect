package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"

	"uneasyconnect/internal/client"
)

func TestSSHFieldHints(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"独立隧道": `vpn: {protocol: ssh, server: office}
network: {mode: socks, routes: {mode: manual, include: ['192.0.2.0/24']}}
`,
		"上游代理": `vpn: {protocol: easyconnect, server: 'https://vpn.example.com'}
connection: {transport: ssh, ssh: {host: office, port: "2222", username: deploy}}
network: {mode: socks}
`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name+".yaml"), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	opts := []nsgotest.Option{nsgotest.Storage(map[string]string{})}
	if nsgotest.Target() == "" {
		opts = append(opts, nsgotest.Environment(core.Environment{OS: core.OSWindows, Idiom: core.IdiomDesktop}))
	}
	a := nsgotest.StartApp(t, func(cx *core.Scope) { start(cx, dir) }, opts...)
	w := a.Surface("title:UnEasyConnect")
	if nsgotest.Target() == "" {
		w.Resize(940, 550)
	}
	for _, name := range []string{"独立隧道", "上游代理"} {
		w.Press("id:sidebar-panel >> " + name)
		if name == "上游代理" {
			w.Press("连接方式")
		}
		w.Find("text:必填。填写服务器 IP 或 SSH Config 中的别名。")
		w.Find("text:SSH Config 的 Port，未设置则用 22")
		w.Find("text:SSH Config 的 User，未设置则用当前系统用户名")
		w.Find("text:留空时跳过密码认证")
		if nsgotest.Target() != "" {
			w.Screenshot(name + "-SSH")
		}
		w.Press("高级设置")
		for _, hint := range []string{"SSH Config 的 IdentityFile", "id_ed25519、id_ecdsa 和 id_rsa", "留空时不提供口令", "留空时读取 ~/.ssh/config", "UserKnownHostsFile", "未设置则用 ~/.ssh/known_hosts", "留空时按已知主机文件验证"} {
			w.Find("text:" + hint)
		}
		if nsgotest.Target() != "" {
			w.ScrollIntoView("text:使用 ProxyJump 时")
			w.Screenshot(name + "-SSH-advanced")
		}
		w.Press("高级设置")
	}
	w.Press("id:SSH 密码来源")
	w.Press("环境变量")
	w.Type("id:来源内容", "DEMO_SSH_PASSWORD")
	w.Press("应用")
	w.Find("text:连接时从所选来源读取。")
	if w.Exists("text:留空时跳过密码认证") {
		t.Fatal("a configured password source was described as a blank field")
	}
}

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
