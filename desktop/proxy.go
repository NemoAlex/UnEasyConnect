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
	if c.external("connection.transport", "connection.use_proxy") {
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
			s := &c.file.Connection.SSH
			form.Children = append(form.Children,
				c.yamlField(cx, "connection.ssh.host", "SSH 主机", &s.Host, "SSH Config 别名或主机名"),
				disclosureRow(cx, "高级设置", c.sshAdvanced),
				core.Show{When: c.sshAdvanced.Get, Then: func(cx *core.Scope) core.Node {
					return core.Group{
						c.yamlFileField(cx, "connection.ssh.config_file", "SSH 配置文件", "选择 SSH 配置文件", "~/.ssh", &s.ConfigFile, "可选，默认使用系统 OpenSSH 配置"),
						c.yamlFileField(cx, "connection.ssh.executable", "SSH 可执行文件", "选择 SSH 可执行文件", "", &s.Executable, "可选，默认使用 ssh"),
					}
				}})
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
