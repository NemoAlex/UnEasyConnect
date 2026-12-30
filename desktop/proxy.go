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
			form.Children = append(form.Children, c.sshHost(cx))
			form.Children = append(form.Children, c.sshFields(cx)...)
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
	form.Children = append(form.Children, ui.FormRow{Title: "连接超时", Detail: "留空时使用 15 秒。", Control: box("flex-row items-center gap-2",
		inputControl(cx, base.Input{
			Label: "连接超时", TestID: "连接超时", DefaultValue: c.seconds, Placeholder: "15",
			OnChange: func(v string) { c.seconds = v; c.changed() },
		}, core.Pt(96), c.locked, nil),
		text("秒", "text-xs text-text-muted"))})
	return form
}

// Keep the source explanation on read-only YAML rows. Editable fields
// show their defaults even when a value hides the input placeholder.
func sshSetting(row ui.FormRow, detail string) ui.FormRow {
	if row.Detail == "" {
		row.Detail = detail
	}
	return row
}

func (c *controller) sshHost(cx *core.Scope) ui.FormRow {
	key, host := "connection.ssh.host", &c.file.Connection.SSH.Host
	if c.file.VPN.Protocol == "ssh" {
		key, host = "vpn.server", &c.file.VPN.Server
	}
	return sshSetting(c.yamlField(cx, key, "SSH 主机", host, "如 192.0.2.10 或 office"),
		"必填。填写服务器 IP 或 SSH Config 中的别名。")
}

func (c *controller) sshFields(cx *core.Scope) []core.Node {
	s := &c.file.Connection.SSH
	user, password, prefix := &s.Username, &s.Password, "connection.ssh."
	passwordHint := "SSH 登录密码，与 VPN 密码分开填写"
	if c.file.VPN.Protocol == "ssh" {
		user, password, prefix = &c.file.VPN.Username, &c.file.VPN.Password, "vpn."
		passwordHint = "SSH 登录密码"
	}
	credential := func(key, label string, value *string, hint, detail string, secret bool) ui.FormRow {
		if c.external(prefix + key) {
			detail = "连接时从所选来源读取。"
		}
		return sshSetting(c.sourceField(cx, prefix+key, label, value, hint, secret), detail)
	}
	return []core.Node{
		sshSetting(c.yamlField(cx, "connection.ssh.port", "SSH 端口", &s.Port, "如 2222"),
			"留空时读取 SSH Config 的 Port，未设置则用 22。"),
		credential("username", "SSH 用户名", user, "如 deploy",
			"留空时读取 SSH Config 的 User，未设置则用当前系统用户名。", false),
		credential("password", "SSH 密码", password, passwordHint,
			"留空时跳过密码认证，按配置尝试私钥或 SSH Agent。", true),
		disclosureRow(cx, "高级设置", c.sshAdvanced),
		core.Show{When: c.sshAdvanced.Get, Then: func(cx *core.Scope) core.Node {
			phrase := c.field(cx, "私钥口令", &s.Passphrase, "用于解锁加密私钥", true)
			if c.external("connection.ssh.passphrase") {
				phrase = yamlRow("私钥口令")
			}
			return core.Group{
				sshSetting(c.yamlFileField(cx, "connection.ssh.identity_file", "SSH 私钥文件", "选择 SSH 私钥文件", "~/.ssh", &s.IdentityFile, "如 ~/.ssh/id_ed25519"),
					"公钥认证时，留空先读 SSH Config 的 IdentityFile。\n未设置则依次尝试 ~/.ssh 下的 id_ed25519、id_ecdsa 和 id_rsa。"),
				sshSetting(phrase, "留空时不提供口令。加密私钥可先在 SSH Agent 中解锁。"),
				sshSetting(c.yamlFileField(cx, "connection.ssh.config_file", "SSH 配置文件", "选择 SSH 配置文件", "~/.ssh", &s.ConfigFile, "~/.ssh/config"),
					"留空时读取 ~/.ssh/config，文件不存在则使用内置默认值。"),
				sshSetting(c.yamlFileField(cx, "connection.ssh.known_hosts_file", "已知主机文件", "选择 known_hosts", "~/.ssh", &s.KnownHostsFile, "~/.ssh/known_hosts"),
					"留空时读取每一跳的 UserKnownHostsFile。\n未设置则用 ~/.ssh/known_hosts。"),
				sshSetting(c.yamlField(cx, "connection.ssh.fingerprint", "SSH 主机指纹", &s.Fingerprint, "SHA256:…（请先向管理员核对）"),
					"留空时按已知主机文件验证。填写后，目标主机只核对此指纹。"),
				gatewayHint("使用 ProxyJump 时，跳板机按各自的 SSH 配置认证。这里的用户名、密码、私钥和口令只用于目标主机。"),
			}
		}},
	}
}
