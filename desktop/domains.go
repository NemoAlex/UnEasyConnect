package main

import (
	"github.com/nsgo-dev/nsgo/base"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/desktop"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"
)

func (c *controller) domainCell(cx *core.Scope, path string, s *connection) core.View {
	d := s.domains
	label := d.Labels[d.Current]
	if d.ReadOnly {
		return telemetryCell(cx, "认证域", ui.Tooltip{Text: "由外部配置来源管理", Trigger: core.Text{Content: label, MaxLines: 1, Class: "text-xs"}})
	}
	colors := ui.ColorsOf(cx)
	hint := "切换认证域将断开并重新连接 VPN"
	if !d.Remember {
		hint += "，仅本次连接生效"
	}
	ref := &core.Ref{}
	return telemetryCell(cx, "认证域", ui.Tooltip{Text: hint, Trigger: base.Button{
		Ref: ref, TestID: "切换认证域", Label: "切换认证域 · " + label,
		Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, AlignSelf: core.AlignStart, Gap: 4, Padding: core.Symmetric(1, 5), Margin: core.Edges{Left: -5}, CornerRadius: 5, MaxWidth: core.Pct(100)},
		StyleFunc: func() core.Style {
			return core.Style{Hover: &core.Style{Background: colors.Hover()}, Active: &core.Style{Background: colors.Pressed()}}
		},
		Children: []core.Node{
			core.Text{Content: label, MaxLines: 1, Style: core.Style{FontSize: 12.5, FlexShrink: core.Shrink(1), MinWidth: core.Pt(0)}, StyleFunc: textColor(colors.Accent)},
			tintedIcon(lucide.ChevronDown, 13, colors.Accent),
		},
		OnPress: func(core.PressEvent) {
			ref.Measure(func(_, page core.Bounds, ok bool) {
				if !ok {
					return
				}
				items := make([]desktop.MenuItem, len(d.Labels))
				for i, name := range d.Labels {
					items[i] = desktop.MenuItem{Label: name, Radio: true, Checked: i == d.Current, OnSelect: func() {
						if i == d.Current || c.sessions[path] != s || s.state != "已连接" || s.domains != d || c.quitting {
							return
						}
						change, err := d.Select(i)
						if err == nil {
							err = c.manager.CheckDomainSwitch(path, change)
						}
						if err != nil {
							c.showSessionError(path, "无法切换认证域", err.Error())
							return
						}
						s.pendingSwitch = change
						s.state = "切换认证域中"
						s.cancel()
						c.updateStatus()
					}}
				}
				at := page.Origin
				at.Y += page.Size.Height
				desktop.PopupMenu(cx, items, at, nil)
			})
		},
	}})
}
