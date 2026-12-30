package main

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"
	"uneasyconnect/internal/client"
)

const gatewayDialog = "网络设置"

type conflictRow struct {
	host, port, owner string
	// Preserve rules for unloaded profiles or dynamic configuration sources.
	unresolved string
}
type gatewayChoice struct {
	name, id, legacy string
	tun              bool
}

// Only offer literal identifiers. Opening the picker must not resolve
// command, file or environment sources.
func (c *controller) gatewayChoices() []gatewayChoice {
	var choices []gatewayChoice
	for _, path := range c.paths {
		f := c.file
		if path != c.path {
			var err error
			f, err = client.OpenProfile(path)
			if err != nil {
				continue
			}
		}
		if (f.Network.Mode != "unified_socks" && f.Network.Mode != "tun") || f.Sources["network.unified_id"].Present() {
			continue
		}
		choice := gatewayChoice{tun: f.Network.Mode == "tun", name: c.name(path), id: client.UnifiedProfileID(path, f.Network.UnifiedID)}
		if !choice.tun && f.Network.UnifiedID == "" && !f.Sources["vpn.server"].Present() {
			choice.legacy = f.VPN.Server
		}
		choices = append(choices, choice)
	}
	return choices
}

func savedConflictRow(host, port, id string, choices []gatewayChoice) conflictRow {
	row := conflictRow{host: host, port: port, unresolved: id}
	for _, choice := range choices {
		if choice.id == id {
			row.owner = choice.id
			row.unresolved = ""
			return row
		}
	}
	for _, choice := range choices {
		if choice.legacy == id {
			if row.owner != "" {
				row.owner = ""
				return row
			}
			row.owner = choice.id
		}
	}
	if row.owner != "" {
		row.unresolved = ""
	}
	return row
}

func parseConflictRows(raw string, choices []gatewayChoice) ([]conflictRow, error) {
	var rows []conflictRow
	for i, line := range strings.Split(raw, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		target, name, named := strings.Cut(line, "=")
		target = strings.TrimSpace(target)
		host, port := client.SplitNetworkRule(target)
		key, err := client.NetworkRuleKey(host, port)
		if err != nil || strings.HasSuffix(target, ":") {
			return nil, fmt.Errorf("粘贴内容第 %d 行格式错误，请使用 10.0.0.0/8 或 git.example:443 等格式", i+1)
		}
		host, port = client.SplitNetworkRule(key)
		row := conflictRow{host: host, port: port}
		if named {
			for _, choice := range choices {
				if strings.EqualFold(strings.TrimSpace(name), choice.name) {
					row.owner = choice.id
					break
				}
			}
			if row.owner == "" {
				return nil, fmt.Errorf("粘贴内容第 %d 行的配置不可用，请检查配置名称", i+1)
			}
		}
		rows = append(rows, row)
	}
	return rows, nil
}

func conflictRoutes(rows []conflictRow, choices []gatewayChoice) (map[string]string, error) {
	routes := map[string]string{}
	for i, r := range rows {
		host := strings.TrimSpace(r.host)
		port, id := strings.TrimSpace(r.port), r.owner
		if id == "" {
			id = r.unresolved
		} else {
			var matched string
			for _, choice := range choices {
				if choice.id != id {
					continue
				}
				if matched != "" {
					return nil, fmt.Errorf("「%s」和「%s」的连接标识重复，请检查配置文件", matched, choice.name)
				}
				matched = choice.name
			}
			if matched == "" {
				return nil, fmt.Errorf("第 %d 行的配置不可用，请重新选择连接", i+1)
			}
		}
		if strings.TrimSpace(r.host) == "" && port == "" && id == "" {
			continue
		}
		if host == "" {
			return nil, fmt.Errorf("请填写第 %d 行的目标地址", i+1)
		}
		if id == "" {
			return nil, fmt.Errorf("请选择第 %d 行使用的连接", i+1)
		}
		target, err := client.NetworkRuleKey(host, port)
		if err != nil {
			return nil, fmt.Errorf("第 %d 行：%w", i+1, err)
		}
		if _, ok := routes[target]; ok {
			return nil, fmt.Errorf("第 %d 行的目标地址和端口重复", i+1)
		}
		routes[target] = id
	}
	return routes, nil
}

func (c *controller) gatewaySettingsDialog(cx *core.Scope, panel ui.Dialog, cancel core.Node) core.Node {
	path := c.manager.GatewaySettingsPath
	settings, err := client.LoadGatewaySettings(path)
	if err != nil {
		panel.Description = err.Error()
		panel.Footer = []core.Node{cancel}
		return panel
	}
	choices := c.gatewayChoices()
	options := make([]ui.Option[string], 0, len(choices))
	for _, choice := range choices {
		mode := modeName("unified_socks")
		if choice.tun {
			mode = modeName("tun")
		}
		options = append(options, ui.Option[string]{Value: choice.id, Label: choice.name, Trailing: text(mode, "text-xs text-text-muted")})
	}
	var rows []conflictRow
	for target, id := range settings.Routes {
		host, port := client.SplitNetworkRule(target)
		row := savedConflictRow(host, port, id, choices)
		rows = append(rows, row)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].host+":"+rows[i].port < rows[j].host+":"+rows[j].port })
	warning := core.NewSignal(cx, "")
	revision := core.NewSignal(cx, 0)
	refresh := func() { warning.Set(""); revision.Set(revision.GetUntracked() + 1) }
	save := func() {
		routes, err := conflictRoutes(rows, choices)
		if err != nil {
			warning.Set(err.Error())
			return
		}
		for i, row := range rows {
			key, _ := client.NetworkRuleKey(row.host, row.port)
			if row.unresolved != "" && settings.Routes[key] != row.unresolved {
				warning.Set(fmt.Sprintf("第 %d 行的配置不可用，请重新选择连接或删除该规则", i+1))
				return
			}
		}
		next := settings
		next.Routes = routes
		if err := next.Save(path); err != nil {
			warning.Set(err.Error())
			return
		}
		c.dialog.Set("")
		c.redraw()
	}
	panel.Style.Width = core.Pt(670)
	panel.Description = "保存后，请断开所有系统TUN 和 SOCKS5共享端口连接，再重新连接。"
	panel.Children = []core.Node{
		box("gap-1.5", text("SOCKS5共享端口监听地址（仅限回环地址）", "text-xs font-medium text-text-muted"),
			ui.Input{AutoFocus: true, Label: "回环监听地址", TestID: "回环监听地址", DefaultValue: settings.Listen, Placeholder: client.DefaultGatewayListen, NoAutoCorrect: true,
				OnChange: func(s string) { settings.Listen = strings.TrimSpace(s); warning.Set("") }, OnSubmit: func(s string) { settings.Listen = strings.TrimSpace(s); save() }}),
		box("gap-2",
			text("冲突规则（可选）", "text-sm font-medium"),
			text("默认自动匹配。多个连接同时匹配时，可指定 IPv4 地址、网段或域名使用的连接。", "text-xs text-text-muted"),
			text("支持 *.example.com 这样的通配符。填写端口只匹配对应的 TCP 请求，留空匹配全部端口。", "text-xs text-text-muted"),
			core.Dynamic(func(cx *core.Scope) core.Node {
				revision.Get()
				if len(options) == 0 && len(rows) == 0 {
					return text("暂无可选配置。请先在「本机接入」中选择「系统TUN」或「SOCKS5共享端口」并保存配置。", "text-xs text-text-muted")
				}
				if len(rows) == 0 {
					return nil
				}
				list := box("gap-2", box("flex-row items-center gap-2", box("flex-1", text("目标地址", "text-xs text-text-muted")), box("w-20", text("端口", "text-xs text-text-muted")), box("flex-1", text("使用连接", "text-xs text-text-muted")), box("w-8")))
				for i := range rows {
					row := &rows[i]
					field := func(label, hint string, value *string) ui.Input {
						id := fmt.Sprintf("%s%d", label, i+1)
						return ui.Input{Label: id, TestID: id, Placeholder: hint, DefaultValue: *value, NoAutoCorrect: true, OnChange: func(v string) { *value = v; warning.Set("") }}
					}
					host := field("目标地址", "10.20.0.0/16", &row.host)
					host.Ref = &core.Ref{}
					host.PasteBehavior = core.PasteReport
					host.OnPaste = func(e core.PasteEvent) {
						if !strings.ContainsAny(strings.TrimSpace(e.Text), ":=\n") {
							host.Ref.InsertText(strings.TrimSpace(e.Text))
							return
						}
						batch, err := parseConflictRows(e.Text, choices)
						if err != nil {
							warning.Set(err.Error())
							return
						}
						if len(batch) == 1 && batch[0].owner == "" {
							batch[0].owner = row.owner
						}
						rows = slices.Replace(rows, i, i+1, batch...)
						refresh()
					}
					hint := "选择配置"
					if row.unresolved != "" {
						hint = "配置不可用，请重新选择"
					}
					id := fmt.Sprintf("使用连接%d", i+1)
					selected := core.NewSignal(cx, row.owner)
					port := field("端口", "全部", &row.port)
					owner := box("flex-1 min-w-0", ui.Select[string]{
						Label: id, TestID: id, Options: options, Value: selected.Get,
						Placeholder: hint, Style: core.Style{Width: core.Pct(100)},
						Disabled: func() bool { return len(options) == 0 },
						OnChange: func(value string) {
							row.owner = value
							row.unresolved = ""
							selected.Set(value)
							warning.Set("")
						},
					})
					remove := fmt.Sprintf("删除冲突规则%d", i+1)
					list.Children = append(list.Children, box("flex-row items-center gap-2", box("flex-1 min-w-0", host), box("w-20", port), owner,
						ui.Button{Label: remove, TestID: remove, Icon: lucide.Minus, IconSize: 16, Variant: ui.ButtonGhost, OnPress: func() { rows = slices.Delete(rows, i, i+1); refresh() }}))
				}
				return list
			}),
			box("flex-row", ui.Button{
				Text: "添加规则", TestID: "添加冲突规则", Label: "添加冲突规则",
				Icon: lucide.Plus, IconSize: 14, Variant: ui.ButtonOutline,
				Disabled: func() bool { return len(options) == 0 },
				OnPress:  func() { rows = append(rows, conflictRow{}); refresh() },
			}),
			core.Show{When: func() bool { revision.Get(); return len(rows) > 0 }, Then: func(*core.Scope) core.Node {
				return text("两种模式分别选择本模式的连接。指定连接不可用时，已接管的请求会被拒绝。", "text-xs text-text-muted")
			}}),
		dialogWarning(cx, warning),
	}
	panel.Footer = []core.Node{cancel, button("保存网络设置", true, nil, save)}
	return panel
}
