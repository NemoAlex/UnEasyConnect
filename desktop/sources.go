package main

import (
	"encoding/json"
	"strings"

	"github.com/nsgo-dev/nsgo/base"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"

	"uneasyconnect/internal/client"
)

func sourceDisplay(s client.ValueSource) (string, string, string) {
	switch {
	case s.Env != "":
		return "env", "环境变量", s.Env
	case s.File != "":
		return "file", "文件", s.File
	case len(s.Command) > 0:
		data, _ := json.Marshal(s.Command)
		return "command", "外部命令", string(data)
	}
	return "literal", "直接填写", ""
}

func dialogWarning(cx *core.Scope, warning *core.Signal[string]) core.Node {
	colors := ui.ColorsOf(cx)
	return core.Show{
		When: func() bool { return warning.Get() != "" },
		Then: func(*core.Scope) core.Node {
			return core.View{
				Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 6},
				Children: []core.Node{
					tintedIcon(lucide.CircleAlert, 14, colors.Danger),
					core.Text{Class: "flex-1 text-xs text-danger", ContentFunc: warning.Get},
				},
			}
		},
	}
}

func (c *controller) sourceButton(cx *core.Scope, label, key string) core.Node {
	colors := ui.ColorsOf(cx)
	return inputAddonButton(cx, label+"来源", label+"来源", "字段来源", c.locked, func() {
		c.sourceKey = key
		c.dialog.Set("字段来源 · " + label)
	}, tintedIcon(lucide.Ellipsis, 14, colors.Muted))
}

func (c *controller) sourceField(cx *core.Scope, key, label string, value *string, hint string, secret bool) ui.FormRow {
	addon := c.sourceButton(cx, label, key)
	if s, ok := c.file.Sources[key]; ok {
		colors, tints := ui.ColorsOf(cx), ui.TintsOf(cx)
		_, kind, ref := sourceDisplay(s)
		if len(s.Command) > 0 {
			if secret {
				ref = s.Command[0]
			} else {
				ref = strings.Join(s.Command, " ")
			}
		}
		kindChip := core.View{
			Style: core.Style{Padding: core.Symmetric(2, 6), CornerRadius: 4, Margin: core.Edges{Left: 6}, FlexShrink: core.NoShrink},
			StyleFunc: func() core.Style {
				if c.locked() {
					return core.Style{Background: colors.Hover()}
				}
				return core.Style{Background: tints.Accent()}
			},
			Children: []core.Node{core.Text{
				Content: kind, Style: core.Style{FontSize: 11, FontWeight: ui.Medium},
				StyleFunc: func() core.Style {
					if c.locked() {
						return core.Style{Color: colors.Muted()}
					}
					return core.Style{Color: colors.Accent()}
				},
			}},
		}
		refText := ui.Tooltip{
			Text:  ref,
			Style: core.Style{FlexGrow: 1, FlexShrink: core.Shrink(1), MinWidth: core.Pt(0), Margin: core.Edges{Left: 6, Right: 6}},
			Trigger: core.Text{
				Content: ref, MaxLines: 1,
				Style: core.Style{FontFamily: ui.Mono, FontSize: 12.5},
				StyleFunc: func() core.Style {
					if c.locked() {
						return core.Style{Color: colors.Muted()}
					}
					return core.Style{Color: colors.Text()}
				},
			},
		}
		divider := core.View{
			Style: core.Style{Width: core.Pt(1), Height: core.Pct(100), FlexShrink: core.NoShrink},
			StyleFunc: func() core.Style {
				if c.locked() {
					return core.Style{Background: colors.Line()}
				}
				return core.Style{Background: ui.Mix(colors.Background(), colors.Accent(), 0.28)}
			},
		}
		sourceBox := core.View{
			Style: core.Style{
				Width: core.Pt(fieldWidth), Height: core.Pt(30), CornerRadius: ui.RadiusControl,
				BorderWidth: 1, Direction: core.Row, AlignItems: core.AlignCenter, Overflow: core.Hidden,
			},
			StyleFunc: func() core.Style {
				if c.locked() {
					return core.Style{Background: colors.Inset(), BorderColor: colors.Border(), Opacity: core.Alpha(0.65)}
				}
				return core.Style{
					Background:  ui.Mix(colors.Background(), colors.Accent(), 0.05),
					BorderColor: ui.Mix(colors.Background(), colors.Accent(), 0.34),
				}
			},
			Children: []core.Node{kindChip, refText, divider, addon},
		}
		return ui.FormRow{Title: label, Control: sourceBox}
	}
	return c.inputField(cx, label, value, hint, secret, c.locked, addon)
}

func (c *controller) totpField(cx *core.Scope) core.Node {
	v := &c.file.VPN
	if c.external("vpn.easyconnect.totp_secret") {
		return c.sourceField(cx, "vpn.easyconnect.totp_secret", "TOTP 密钥", &v.TOTPSecret, "", true)
	}
	if _, ok := c.file.Sources["vpn.totp_code"]; ok || v.TOTPCode != "" {
		return c.sourceField(cx, "vpn.totp_code", "TOTP", &v.TOTPCode, "动态验证码", true)
	}
	return c.sourceField(cx, "vpn.totp_secret", "TOTP 密钥", &v.TOTPSecret, "Base32 密钥或 otpauth://totp/ 链接", true)
}

func (c *controller) sourceDialog(cx *core.Scope, panel ui.Dialog, cancel core.Node) core.Node {
	panel.Style.Width = core.Pt(518)
	path, key := c.path, c.sourceKey
	totpRow := panel.Title == "字段来源 · TOTP" || panel.Title == "字段来源 · TOTP 密钥"
	initial, _, raw := sourceDisplay(c.file.Sources[key])
	mode := core.NewSignal(cx, initial)
	warning := core.NewSignal(cx, "")
	draft := map[string]string{initial: raw}
	apply := func() {
		if path != c.path || c.locked() {
			return
		}
		m := mode.Get()
		var src client.ValueSource
		switch m {
		case "env":
			src.Env = strings.TrimSpace(draft[m])
		case "file":
			src.File = draft[m]
		case "command":
			if json.Unmarshal([]byte(draft[m]), &src.Command) != nil || len(src.Command) == 0 {
				warning.Set("请填写非空的 JSON 字符串数组")
				return
			}
		}
		if m != "literal" {
			if err := src.Validate(); err != nil {
				warning.Set(err.Error())
				return
			}
		}
		if !client.ValidSourceKey(key) {
			warning.Set("请填写有效的配置字段路径")
			return
		}
		if c.file.Sources == nil {
			c.file.Sources = client.Sources{}
		}
		delete(c.file.Sources, key)
		if totpRow && (m != initial || key == "vpn.easyconnect.totp_secret") {
			key = "vpn.totp_secret"
			if m == "command" && m != initial {
				key = "vpn.totp_code"
			}
		}
		if m != "literal" {
			c.file.Sources[key] = src
			if key == "vpn.totp_secret" || key == "vpn.totp_code" {
				c.file.VPN.TOTPCode, c.file.VPN.TOTPSecret = "", ""
				if key == "vpn.totp_code" {
					delete(c.file.Sources, "vpn.totp_secret")
				} else {
					delete(c.file.Sources, "vpn.totp_code")
				}
				delete(c.file.Sources, "vpn.easyconnect.totp_secret")
				if ec := c.file.VPN.EasyConnect; ec != nil {
					ec.TOTPSecret = ""
				}
			}
		}
		c.dialog.Set("")
		c.changed()
		c.redraw()
	}
	panel.Children = append(panel.Children, section(choiceRow("来源", mode.Get, func(v string) { warning.Set(""); mode.Set(v) }, nil, "literal", "直接填写", "env", "环境变量", "file", "文件", "command", "外部命令")),
		core.Dynamic(func(scope *core.Scope) core.Node {
			m := mode.Get()
			if m == "literal" {
				return text("移除来源后，可在原输入框中直接填写。", "text-xs text-text-muted")
			}
			if m == "command" {
				field := key
				if totpRow && initial != "command" {
					field = "vpn.totp_code"
				}
				return c.commandEditor(scope, field, draft[m], func(v string) { draft[m] = v; warning.Set("") })
			}
			hint, help := "环境变量名，例如 VPN_PASSWORD", "只填写变量名，连接时读取。"
			if m == "file" {
				hint, help = "文件路径，可相对于配置文件", "读取 UTF-8 文本，去除末尾换行。"
			}
			if totpRow {
				if m == initial && key == "vpn.totp_code" {
					help += " 内容为六位动态验证码。"
				} else {
					help += " 内容为 TOTP 密钥。"
				}
			}
			if m == "file" {
				val := core.NewSignal(scope, draft[m])
				set := func(v string) {
					draft[m] = v
					val.Set(v)
					warning.Set("")
				}
				picker := c.fileButton(scope, "来源文件", "选择来源文件", "", func() string { return draft[m] }, c.locked, func(picked string) {
					if !scope.Disposed() && c.dialog.GetUntracked() == panel.Title {
						set(picked)
					}
				})
				field := inputControl(scope, base.Input{
					TestID: "来源内容", Label: "来源内容", Value: val.Get, Placeholder: hint, OnChange: set,
					OnSubmit: func(v string) { set(v); apply() },
				}, core.Pct(100), c.locked, picker)
				return box("gap-1.5", field, text(help, "text-xs text-text-muted"))
			}
			return box("gap-1.5", ui.Input{
				TestID: "来源内容", Label: "来源内容", DefaultValue: draft[m], Placeholder: hint, NoAutoCorrect: true,
				OnChange: func(v string) { draft[m] = v; warning.Set("") },
				OnSubmit: func(v string) { draft[m] = v; apply() },
			}, text(help, "text-xs text-text-muted"))
		}), dialogWarning(cx, warning))
	panel.Footer = []core.Node{cancel, button("应用", true, c.locked, apply)}
	return panel
}

// YAML-only sources are never resolved by the editor.
func (c *editorState) external(keys ...string) bool {
	for _, key := range keys {
		if _, ok := c.file.Sources[key]; ok {
			return true
		}
		for k := range c.file.Sources {
			if strings.HasPrefix(k, key+".") {
				return true
			}
		}
	}
	return false
}

func yamlRow(title string) ui.FormRow {
	return ui.FormRow{Title: title, Detail: "由外部来源提供，请在 YAML 中修改"}
}

func (c *controller) yamlField(cx *core.Scope, key, label string, value *string, hint string) ui.FormRow {
	if c.external(key) {
		return yamlRow(label)
	}
	return c.field(cx, label, value, hint, false)
}
