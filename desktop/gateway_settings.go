package main

import (
	"fmt"
	"sort"
	"strings"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/ui"
	"uneasyconnect/internal/client"
)

const gatewayDialog = "统一 SOCKS5 网关设置"

func (c *controller) gatewaySettingsDialog(cx *core.Scope, panel ui.Dialog, cancel core.Node) core.Node {
	path := c.manager.GatewaySettingsPath
	settings, err := client.LoadGatewaySettings(path)
	if err != nil {
		panel.Description = err.Error()
		panel.Footer = []core.Node{cancel}
		return panel
	}
	var entries []string
	for target, id := range settings.Routes {
		entries = append(entries, target+" = "+id)
	}
	sort.Strings(entries)
	rules := strings.Join(entries, "\n")
	warning := core.NewSignal(cx, "")
	save := func() {
		settings.Routes = map[string]string{}
		for i, line := range strings.Split(rules, "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			target, owner, ok := strings.Cut(line, "=")
			target, owner = strings.TrimSpace(target), strings.TrimSpace(owner)
			if !ok || owner == "" || settings.Routes[target] != "" {
				warning.Set(fmt.Sprintf("第 %d 行格式错误或目标重复", i+1))
				return
			}
			settings.Routes[target] = owner
		}
		if err := settings.Save(path); err != nil {
			warning.Set(err.Error())
			return
		}
		c.dialog.Set("")
		c.redraw()
	}
	panel.Description = "所有使用统一 SOCKS5 网关的配置共用此设置。先断开这些连接，再重新连接以应用更改。"
	panel.Children = []core.Node{
		box("gap-1.5",
			text("回环监听地址", "text-xs font-medium text-text-muted"),
			ui.Input{
				AutoFocus: true, Label: "回环监听地址", TestID: "回环监听地址", DefaultValue: settings.Listen,
				Placeholder: client.DefaultGatewayListen, NoAutoCorrect: true,
				OnChange: func(s string) { settings.Listen = strings.TrimSpace(s); warning.Set("") },
				OnSubmit: func(s string) { settings.Listen = strings.TrimSpace(s); save() },
			}),
		box("gap-1.5",
			text("冲突规则（可选，每行一条）", "text-xs font-medium text-text-muted"),
			ui.Input{
				Label: "冲突规则", TestID: "冲突规则", Multiline: true, NoAutoCorrect: true,
				DefaultValue: rules, Placeholder: "git.example:443 = office",
				OnChange: func(s string) { rules = s; warning.Set("") },
			},
			text("格式为 域名或 IP:端口 = 连接标识。未填写的目标自动匹配。", "text-xs text-text-muted")),
		dialogWarning(cx, warning),
	}
	panel.Footer = []core.Node{cancel, button("保存全局设置", true, nil, save)}
	return panel
}
