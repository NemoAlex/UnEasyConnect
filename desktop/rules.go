package main

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"

	"uneasyconnect/internal/protocol"
)

type hostRow struct{ name, ip string }
type networkDraft struct {
	include, exclude, servers, domains, pins []string
	hosts                                    []hostRow
	dnsFollowsMode                           bool
}

func defaultDNSMode(mode string) string {
	if mode == "socks" || mode == "unified_socks" {
		return "auto"
	}
	return "disabled"
}

func (c *controller) resetRules() {
	n := c.file.Network
	d := networkDraft{
		include: slices.Clone(n.Routes.Include), exclude: slices.Clone(n.Routes.Exclude),
		servers: slices.Clone(n.DNS.Servers), domains: slices.Clone(n.DNS.Domains),
		pins: splitList(c.file.Connection.TLS.Fingerprint),
	}
	for name, ip := range n.Hosts {
		if _, external := c.file.Sources["network.hosts."+name]; !external {
			d.hosts = append(d.hosts, hostRow{name, ip})
		}
	}
	slices.SortFunc(d.hosts, func(a, b hostRow) int { return strings.Compare(a.name, b.name) })
	c.rulesDraft = d
}

func (c *controller) showRules() {
	if c.file.VPN.Protocol == "ssh" {
		c.tab.Set("分流规则")
		return
	}
	switch c.file.Network.Mode {
	case "tun", "unified_socks":
		c.tab.Set("分流规则")
	case "socks":
		c.tab.Set("域名解析")
	}
}

func splitList(s string) []string {
	var out []string
	for _, part := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == '，' || r == '\n' }) {
		if v := strings.TrimSpace(part); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func (c *editorState) applyRules() error {
	n := &c.file.Network
	d := &c.rulesDraft
	n.Routes.Include = splitList(strings.Join(d.include, ","))
	n.Routes.Exclude = splitList(strings.Join(d.exclude, ","))
	n.DNS.Servers = splitList(strings.Join(d.servers, ","))
	n.DNS.Domains = splitList(strings.Join(d.domains, ","))
	if _, external := c.file.Sources["network.hosts"]; n.Mode == "web" || external {
		return nil
	}
	hosts := map[string]string{}
	for name := range n.Hosts {
		if _, ok := c.file.Sources["network.hosts."+name]; ok {
			hosts[name] = ""
		}
	}
	for _, row := range d.hosts {
		name, ip := strings.TrimSpace(row.name), strings.TrimSpace(row.ip)
		if name == "" && ip == "" {
			continue
		}
		key, e := protocol.NormalizeHost(name)
		if e != nil {
			return fmt.Errorf("请填写有效的映射域名，例如 app.example.com")
		}
		if _, ok := hosts[key]; ok {
			return fmt.Errorf("映射域名「%s」重复", name)
		}
		addr, e := netip.ParseAddr(ip)
		if e != nil || !protocol.ValidHostIP(addr) {
			return fmt.Errorf("请为「%s」填写有效的 IPv4 地址", name)
		}
		hosts[key] = ip
	}
	n.Hosts = hosts
	return nil
}

// listEditor keeps the add/remove controls and their inputs under the same lock.
type listEditor struct {
	c        *controller
	title    string
	disabled func() bool
	onEdit   func()
}

func (c *controller) list(title string) listEditor {
	return listEditor{c: c, title: title, disabled: c.locked}
}
func (l listEditor) changed(rebuild bool) {
	if l.onEdit != nil {
		l.onEdit()
	}
	l.c.changed()
	if rebuild {
		l.c.redraw()
	}
}
func (l listEditor) group(form *ui.FormSection, count int, add func(), remove func(int), fields func(int) core.Node) {
	actionTitle := l.title
	if strings.HasPrefix(actionTitle, "VPN ") {
		actionTitle = " " + actionTitle
	}
	addID := "添加" + actionTitle
	form.Children = append(form.Children, ui.FormRow{Title: l.title, Control: ui.Button{
		Text: "添加", Label: addID, TestID: addID, Icon: lucide.Plus, IconSize: 14, Variant: ui.ButtonGhost, Disabled: l.disabled,
		OnPress: func() { add(); l.changed(true) },
	}})
	for i := 0; i < count; i++ {
		id := fmt.Sprintf("删除%s%d", actionTitle, i+1)
		form.Children = append(form.Children, box("px-3 py-2 flex-row items-center gap-2", fields(i), ui.Button{
			Label: id, TestID: id, Icon: lucide.Minus, IconSize: 16, Variant: ui.ButtonGhost, Disabled: l.disabled,
			OnPress: func() { remove(i); l.changed(true) },
		}))
	}
}

func (l listEditor) input(label, hint string, index int, value *string, batch func([]string)) core.Node {
	id := fmt.Sprintf("%s%d", label, index+1)
	ref := &core.Ref{}
	return core.View{
		Class: "flex-1",
		StyleFunc: func() core.Style {
			if l.disabled != nil && l.disabled() {
				return core.Style{Opacity: core.Alpha(0.55)}
			}
			return core.Style{}
		},
		Children: []core.Node{ui.Input{
			Ref: ref, Label: id, TestID: id, DefaultValue: *value, Placeholder: hint, NoAutoCorrect: true, Disabled: l.disabled,
			OnChange:      func(s string) { *value = s; l.changed(false) },
			PasteBehavior: core.PasteReport, OnPaste: func(e core.PasteEvent) {
				if l.disabled() {
					return
				}
				parts := splitList(e.Text)
				if batch != nil && (len(parts) > 1 || label == "域名" && strings.Contains(e.Text, "=")) {
					batch(parts)
					return
				}
				ref.InsertText(e.Text)
			},
		}},
	}
}

func (l listEditor) rows(form *ui.FormSection, hint string, rows *[]string, required bool) {
	if required && *rows == nil {
		*rows = []string{""}
	}
	l.group(form, len(*rows), func() { *rows = append(*rows, "") }, func(i int) {
		*rows = slices.Delete(*rows, i, i+1)
	}, func(i int) core.Node {
		return l.input(l.title, hint, i, &(*rows)[i], func(parts []string) {
			*rows = slices.Replace(*rows, i, i+1, parts...)
			l.changed(true)
		})
	})
}

func (c *controller) hostList(form *ui.FormSection) {
	rows := &c.rulesDraft.hosts
	l := c.list("域名映射")
	l.group(form, len(*rows), func() { *rows = append(*rows, hostRow{}) }, func(i int) {
		*rows = slices.Delete(*rows, i, i+1)
	}, func(i int) core.Node {
		h := &(*rows)[i]
		paste := func(parts []string) {
			var entries []hostRow
			for _, part := range parts {
				name, ip, ok := strings.Cut(part, "=")
				if !ok {
					c.setNotice(noticeError, "批量粘贴域名映射时，请使用 域名=IP 格式")
					return
				}
				entries = append(entries, hostRow{strings.TrimSpace(name), strings.TrimSpace(ip)})
			}
			*rows = slices.Replace(*rows, i, i+1, entries...)
			l.changed(true)
		}
		return box("flex-1 flex-row items-center gap-2",
			l.input("域名", "app.example.com", i, &h.name, paste),
			core.Icon{SVG: lucide.ArrowRight(), Class: "size-4 text-text-muted"},
			l.input("映射地址", "10.20.0.8", i, &h.ip, nil))
	})
}

func (c *controller) rules() []ui.FormSection {
	n := &c.file.Network
	sections := c.routeSections()
	hostsForm := ui.FormSection{Title: "静态域名映射"}
	if _, external := c.file.Sources["network.hosts"]; external {
		hostsForm.Children = append(hostsForm.Children, yamlRow("域名映射"))
	} else {
		c.hostList(&hostsForm)
		for _, name := range slices.Sorted(maps.Keys(n.Hosts)) {
			if _, ok := c.file.Sources["network.hosts."+name]; ok {
				hostsForm.Children = append(hostsForm.Children, yamlRow(name))
			}
		}
	}
	hostsForm.Footer = "映射优先于 DNS，禁用 DNS 后仍然生效。可在域名栏批量粘贴「域名=IP」。"
	if n.Mode == "unified_socks" {
		hostsForm.Footer = "静态映射优先于 DNS，目标 IP 和端口仍须获得 VPN 服务器授权。可在域名栏批量粘贴「域名=IP」。"
	}
	if c.file.VPN.Protocol == "ssh" {
		hostsForm.Footer = "静态映射优先，映射后的 IP 和端口也必须符合分流规则。"
	}
	return append(sections, hostsForm)
}

func (c *controller) routeSections() []ui.FormSection {
	n := &c.file.Network
	draft := &c.rulesDraft
	var sections []ui.FormSection
	if c.file.VPN.Protocol == "ssh" {
		r := &n.Routes
		form := ui.FormSection{Title: "SSH 分流规则", Footer: "域名交给 SSH 服务器解析。排除网段仅适用于 IP 和静态映射。TUN 按地址接管流量，未获准的端口和 UDP 会被拒绝。"}
		if c.external("network.routes.mode") {
			form.Children = append(form.Children, yamlRow("路由模式"))
		} else {
			if r.Mode == "" && n.Mode == "socks" {
				r.Mode = "global"
			}
			form.Children = append(form.Children, c.choices("路由模式", &r.Mode, "manual", "自定义", "global", "全局代理"))
			if r.Mode == "manual" {
				if c.external("network.routes.include") {
					form.Children = append(form.Children, yamlRow("包含目标"))
				} else {
					c.list("包含目标").rows(&form, "10.0.0.0/8、*.corp.example 或 db.example:3306", &draft.include, true)
				}
			}
		}
		if c.external("network.routes.exclude") {
			form.Children = append(form.Children, yamlRow("排除地址"))
		} else {
			c.list("排除地址").rows(&form, "IPv4 地址或网段", &draft.exclude, false)
		}
		sections = append(sections, form)
		return sections
	}
	if n.Mode == "tun" || n.Mode == "unified_socks" {
		routeForm := ui.FormSection{Title: "流量分流"}
		r := &n.Routes
		if r.Mode == "" {
			r.Mode = "auto"
		}
		if c.external("network.routes.mode") {
			routeForm.Children = append(routeForm.Children, yamlRow("路由模式"))
		} else {
			routeForm.Children = append(routeForm.Children, c.choices("路由模式", &r.Mode, "auto", "VPN 服务器下发", "global", "全局代理", "manual", "自定义"))
			hint := "采用 VPN 服务器下发的网段和旁路规则。"
			switch r.Mode {
			case "global":
				hint = "除排除地址外，所有 IPv4 流量都尝试通过 VPN，仍需 VPN 服务器授权。"
			case "manual":
				hint = "仅使用指定网段，VPN DNS 单独配置。"
			}
			if n.Mode == "unified_socks" {
				switch r.Mode {
				case "global":
					hint = "所有发往 SOCKS5共享端口的 IPv4 TCP 请求都参与匹配，仍需 VPN 服务器授权。"
				case "manual":
					hint = "仅匹配指定网段内的 IPv4 地址，仍需 VPN 服务器授权。VPN DNS 单独配置。"
				default:
					hint = "根据 VPN 服务器下发的域名、IP 网段和 TCP 端口自动匹配连接。"
				}
				routeForm.Footer = "排除地址不使用此连接。没有匹配的连接时，代理会拒绝请求，不会直连。"
			} else {
				hint += "自动排除保留网段和 VPN 连接端点。"
			}
			routeForm.Children = append(routeForm.Children, gatewayHint(hint))
			if r.Mode == "manual" {
				if c.external("network.routes.include") {
					routeForm.Children = append(routeForm.Children, yamlRow("包含网段"))
				} else {
					c.list("包含网段").rows(&routeForm, "IPv4 网段，例如 10.0.0.0/8", &draft.include, true)
				}
			}
		}
		if c.external("network.routes.exclude") {
			routeForm.Children = append(routeForm.Children, yamlRow("排除地址"))
		} else {
			c.list("排除地址").rows(&routeForm, "IPv4 地址或网段，例如 192.168.0.0/16", &draft.exclude, false)
		}
		sections = append(sections, routeForm)
	}
	dnsForm := ui.FormSection{Title: "DNS 解析"}
	d := &n.DNS
	if d.Mode == "" {
		d.Mode = "disabled"
	}
	if c.external("network.dns.mode") {
		dnsForm.Children = append(dnsForm.Children, yamlRow("DNS 模式"))
	} else {
		dnsForm.Children = append(dnsForm.Children, c.choices("DNS 模式", &d.Mode, "auto", "自动", "manual", "手动", "disabled", "禁用"))
		hint := "使用 VPN 服务器下发的 DNS 服务器解析域名。"
		switch d.Mode {
		case "manual":
			hint = "通过 VPN 查询下方指定的 DNS 服务器。"
		case "disabled":
			hint = "不查询 VPN DNS，静态域名映射仍然生效。"
		}
		dnsForm.Children = append(dnsForm.Children, gatewayHint(hint))
	}
	if d.Mode == "manual" {
		if c.external("network.dns.servers") {
			dnsForm.Children = append(dnsForm.Children, yamlRow("DNS 服务器"))
		} else {
			c.list("DNS 服务器").rows(&dnsForm, "IPv4 地址，例如 10.20.0.53", &draft.servers, true)
		}
	}
	if (n.Mode == "tun" || n.Mode == "unified_socks") && d.Mode != "disabled" {
		if c.external("network.dns.domains") {
			dnsForm.Children = append(dnsForm.Children, yamlRow("分域后缀"))
		} else {
			c.list("分域后缀").rows(&dnsForm, "例如 corp.example，不含 *.", &draft.domains, false)
		}
		dnsForm.Footer = "例如 corp.example 可匹配该域名和所有子域名。留空时不限制域名。"
		if n.Mode == "unified_socks" || n.Mode == "tun" {
			dnsForm.Footer = "需要查询 DNS 时，优先选择后缀匹配最长的连接。留空可解析其他域名。多个连接同等匹配时，请在「网络设置」中指定连接。"
		}
	}
	sections = append(sections, dnsForm)
	return sections
}
