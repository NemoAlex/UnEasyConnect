package main

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/nsgo-dev/nsgo/base"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/ui"
	"uneasyconnect/internal/socks5"
)

type proxyForm struct {
	mode, scheme       string
	host, port         string
	username, password string
}

func readProxy(raw string) proxyForm {
	p := proxyForm{mode: "direct", scheme: "socks5h", port: "1080"}
	if raw == "" {
		return p
	}
	p.mode = "socks5"
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "socks5" && u.Scheme != "socks5h") || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		// Keep proxy mode selected so a malformed import cannot silently become direct.
		return p
	}
	p.scheme = u.Scheme
	p.host, p.port = u.Hostname(), u.Port()
	if u.User != nil {
		p.username = u.User.Username()
		p.password, _ = u.User.Password()
	}
	return p
}

func (p proxyForm) encode() (string, error) {
	if p.mode == "direct" || p.mode == "ssh" {
		return "", nil
	}
	host := strings.TrimSpace(p.host)
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	if host == "" || strings.ContainsAny(host, " /\\@?#[]\t\r\n") || (strings.Contains(host, ":") && net.ParseIP(host) == nil) {
		return "", errors.New("代理主机请填写 IP 地址或域名，端口单独填写")
	}
	port, err := strconv.ParseUint(strings.TrimSpace(p.port), 10, 16)
	if err != nil || port == 0 {
		return "", errors.New("代理端口须为 1 到 65535 的整数")
	}
	u := url.URL{Scheme: p.scheme, Host: net.JoinHostPort(host, strconv.Itoa(int(port)))}
	if p.username != "" || p.password != "" {
		if p.username == "" || p.password == "" {
			return "", errors.New("请同时填写代理用户名和密码，或同时留空")
		}
		u.User = url.UserPassword(p.username, p.password)
	}
	raw := u.String()
	if _, err := socks5.New(raw, time.Second); err != nil {
		return "", err
	}
	return raw, nil
}

// Profiles are validated before editing. Keep the original duration when unchanged.
func timeoutSeconds(raw string) string {
	if raw == "" {
		return "15"
	}
	d, _ := time.ParseDuration(raw)
	return strings.TrimRight(strings.TrimRight(fmt.Sprintf("%d.%09d", d/time.Second, d%time.Second), "0"), ".")
}

func (c *controller) outbound(cx *core.Scope) ui.FormSection {
	p := &c.proxy
	form := ui.FormSection{Title: "如何连接 VPN 服务器"}
	if c.file.VPN.Protocol == "ssh" {
		form.Title = "SSH 连接"
		form.Children = append(form.Children, gatewayHint("使用内置 SSH 客户端。如需跳转，请在 SSH Config 中设置 ProxyJump。"))
	} else if c.external("connection.transport", "connection.use_proxy") {
		form.Children = append(form.Children, yamlRow("连接方式"))
	} else if c.external("connection.proxy_url") {
		form.Children = append(form.Children, yamlRow("SOCKS5 代理地址"))
	} else {
		if c.external("connection.ssh") {
			form.Children = append(form.Children, ui.FormRow{Title: "连接方式", Detail: "SSH 隧道使用外部来源，请在 YAML 中切换"})
		} else {
			form.Children = append(form.Children, c.choices("连接方式", &p.mode, "direct", "直连", "socks5", "SOCKS5 代理", "ssh", "SSH 隧道"))
		}
		if p.mode == "ssh" {
			form.Children = append(form.Children, c.yamlField(cx, "connection.ssh.host", "SSH 主机", &c.file.Connection.SSH.Host, "主机名、IP 或 SSH Config 别名"))
			form.Children = append(form.Children, c.sshFields(cx, false)...)
		}
		if p.mode == "socks5" {
			form.Children = append(form.Children,
				c.field(cx, "代理主机", &p.host, "IP 地址或域名", false),
				c.field(cx, "代理端口", &p.port, "1080", false),
				c.field(cx, "代理用户名", &p.username, "可选", false),
				c.field(cx, "代理密码", &p.password, "可选", true))
		}
	}
	if c.external("connection.timeout") {
		form.Children = append(form.Children, yamlRow("连接超时"))
		return form
	}
	form.Children = append(form.Children, ui.FormRow{Title: "连接超时", Control: box("flex-row items-center gap-2",
		inputControl(cx, base.Input{
			Label: "连接超时", TestID: "连接超时", DefaultValue: c.seconds, Placeholder: "默认 15",
			OnChange: func(v string) { c.seconds = v; c.changed() },
		}, core.Pt(96), c.locked, nil),
		text("秒", "text-xs text-text-muted"))})
	return form
}

func (c *controller) sshFields(cx *core.Scope, standalone bool) []core.Node {
	s := &c.file.Connection.SSH
	user, password, prefix := &s.Username, &s.Password, "connection.ssh."
	if standalone {
		user, password, prefix = &c.file.VPN.Username, &c.file.VPN.Password, "vpn."
	}
	return []core.Node{
		c.yamlField(cx, "connection.ssh.port", "SSH 端口", &s.Port, "SSH Config 或 22"),
		c.sourceField(cx, prefix+"username", "SSH 用户名", user, "SSH Config 或当前用户", false),
		c.sourceField(cx, prefix+"password", "SSH 密码", password, "使用密钥时可留空", true),
		disclosureRow(cx, "高级设置", c.sshAdvanced),
		core.Show{When: c.sshAdvanced.Get, Then: func(cx *core.Scope) core.Node {
			var phrase core.Node = c.field(cx, "私钥口令", &s.Passphrase, "加密私钥可填写", true)
			if c.external("connection.ssh.passphrase") {
				phrase = yamlRow("私钥口令")
			}
			return core.Group{
				c.yamlFileField(cx, "connection.ssh.identity_file", "SSH 私钥文件", "选择 SSH 私钥文件", "~/.ssh", &s.IdentityFile, "可选，支持 SSH Agent"), phrase,
				c.yamlFileField(cx, "connection.ssh.config_file", "SSH 配置文件", "选择 SSH 配置文件", "~/.ssh", &s.ConfigFile, "默认 ~/.ssh/config"),
				c.yamlFileField(cx, "connection.ssh.known_hosts_file", "已知主机文件", "选择 known_hosts", "~/.ssh", &s.KnownHostsFile, "默认 ~/.ssh/known_hosts"),
				c.yamlField(cx, "connection.ssh.fingerprint", "SSH 主机指纹", &s.Fingerprint, "末跳公钥 SHA256:…"),
				gatewayHint("默认逐跳检查 known_hosts。指定指纹时，末跳只接受该指纹，请先向管理员核对。"),
			}
		}},
	}
}
