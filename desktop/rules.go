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
	"uneasyconnect/internal/easyconnect"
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
	switch c.file.Network.Mode {
	case "tun":
		c.tab.Set("分流规则")
	case "socks", "unified_socks":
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

func (c *controller) applyRules() error {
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
		key, e := easyconnect.NormalizeHost(name)
		if e != nil {
			return fmt.Errorf("请填写有效的映射域名，例如 app.example.com")
		}
		if _, ok := hosts[key]; ok {
			return fmt.Errorf("映射域名「%s」重复", name)
		}
		addr, e := netip.ParseAddr(ip)
		if e != nil || !easyconnect.ValidHostIP(addr) {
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
	addID := "添加" + l.title
	form.Children = append(form.Children, ui.FormRow{Title: l.title, Control: ui.Button{
		Text: "添加", Label: addID, TestID: addID, Icon: lucide.Plus, IconSize: 14, Variant: ui.ButtonGhost, Disabled: l.disabled,
		OnPress: func() { add(); l.changed(true) },
	}})
	for i := 0; i < count; i++ {
		id := fmt.Sprintf("删除%s%d", l.title, i+1)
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
	draft := &c.rulesDraft
	var sections []ui.FormSection
	if n.Mode == "tun" {
		routeForm := ui.FormSection{Title: "流量分流"}
		r := &n.Routes
		if r.Mode == "" {
			r.Mode = "auto"
		}
		if c.external("network.tun_routes.mode") {
			routeForm.Children = append(routeForm.Children, yamlRow("路由模式"))
		} else {
			routeForm.Children = append(routeForm.Children, c.choices("路由模式", &r.Mode, "auto", "网关下发", "global", "全局代理", "manual", "自定义"))
			hint := "采用网关下发的网段和旁路规则。"
			switch r.Mode {
			case "global":
				hint = "全部 IPv4 流量通过 VPN，网关授权范围不变。"
			case "manual":
				hint = "仅使用指定网段，VPN DNS 单独配置。"
			}
			routeForm.Children = append(routeForm.Children, gatewayHint(hint+"自动排除保留网段和 VPN 连接端点。"))
			if r.Mode == "manual" {
				if c.external("network.tun_routes.include") {
					routeForm.Children = append(routeForm.Children, yamlRow("包含网段"))
				} else {
					c.list("包含网段").rows(&routeForm, "IPv4 网段，例如 10.0.0.0/8", &draft.include, true)
				}
			}
		}
		if c.external("network.tun_routes.exclude") {
			routeForm.Children = append(routeForm.Children, yamlRow("排除地址"))
		} else {
			c.list("排除地址").rows(&routeForm, "IPv4 地址或网段，例如 192.168.0.0/16", &draft.exclude, false)
		}
		sections = append(sections, routeForm)
	}
	dnsForm := ui.FormSection{Title: "DNS 与域名映射"}
	d := &n.DNS
	if d.Mode == "" {
		d.Mode = "disabled"
	}
	if c.external("network.dns.mode") {
		dnsForm.Children = append(dnsForm.Children, yamlRow("DNS 模式"))
	} else {
		dnsForm.Children = append(dnsForm.Children, c.choices("DNS 模式", &d.Mode, "auto", "自动", "manual", "手动", "disabled", "禁用"))
	}
	if d.Mode == "manual" {
		if c.external("network.dns.servers") {
			dnsForm.Children = append(dnsForm.Children, yamlRow("DNS 服务器"))
		} else {
			c.list("DNS 服务器").rows(&dnsForm, "IPv4 地址，例如 10.20.0.53", &draft.servers, true)
		}
	}
	if n.Mode == "tun" && d.Mode != "disabled" {
		if c.external("network.dns.domains") {
			dnsForm.Children = append(dnsForm.Children, yamlRow("分域后缀"))
		} else {
			c.list("分域后缀").rows(&dnsForm, "例如 corp.example，不含 *.", &draft.domains, false)
		}
	}
	if _, external := c.file.Sources["network.hosts"]; external {
		dnsForm.Children = append(dnsForm.Children, yamlRow("域名映射"))
	} else {
		c.hostList(&dnsForm)
		for _, name := range slices.Sorted(maps.Keys(n.Hosts)) {
			if _, ok := c.file.Sources["network.hosts."+name]; ok {
				dnsForm.Children = append(dnsForm.Children, yamlRow(name))
			}
		}
	}
	dnsForm.Footer = "可粘贴多项，用逗号或换行分隔。批量映射请在域名栏粘贴「域名=IP」。"
	sections = append(sections, dnsForm)
	return sections
}
