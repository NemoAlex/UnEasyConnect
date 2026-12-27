package main

import (
	_ "embed"
	"encoding/json"

	"github.com/nsgo-dev/nsgo/base"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/desktop"
	"github.com/nsgo-dev/nsgo/ui"
)

//go:embed PASSWORD_MANAGERS.md
var passwordManagerGuide string

type commandTemplate struct {
	name string
	args []string
}

func commandTemplates(key string) []commandTemplate {
	switch key {
	case "vpn.username", "vpn.password":
		field := "username"
		if key == "vpn.password" {
			field = "password"
		}
		return []commandTemplate{
			{"1Password", []string{"op", "read", "op://Work/VPN/" + field}},
			{"Bitwarden", []string{"bw", "get", field, "Company VPN"}},
			{"pass", []string{"pass", "show", "vpn/" + field}},
		}
	case "vpn.totp_code":
		return []commandTemplate{
			{"1Password", []string{"op", "read", "op://Work/VPN/one-time password?attribute=otp"}},
			{"Bitwarden", []string{"bw", "get", "totp", "Company VPN"}},
			{"pass", []string{"pass", "otp", "vpn/totp"}},
		}
	}
	return nil
}

func (c *controller) commandEditor(cx *core.Scope, key, initial string, change func(string)) core.Node {
	value := core.NewSignal(cx, initial)
	set := func(s string) {
		value.Set(s)
		change(s)
	}
	templates := commandTemplates(key)
	editor := box("gap-2",
		ui.Input{TestID: "来源内容", Label: "来源内容", Value: value.Get, OnChange: set, Multiline: true, NoAutoCorrect: true, Placeholder: `["程序", "参数"]`})
	if len(templates) > 0 {
		row := box("flex-row items-center gap-1.5", text("命令模板", "text-xs text-text-muted"))
		for _, t := range templates {
			tpl := t
			row.Children = append(row.Children, ui.Button{
				Text: tpl.name, Variant: ui.ButtonOutline, Size: ui.SizeSmall,
				OnPress: func() {
					b, _ := json.Marshal(tpl.args)
					set(string(b))
				},
			})
		}
		editor.Children = append(editor.Children, row)
	}
	editor.Children = append(editor.Children,
		ui.Link{Text: "密码管理器配置指南", Href: "PASSWORD_MANAGERS.md", OpenWith: base.LinkOpenApp, OnOpen: func(string) { c.openPasswordManagerGuide() }})
	return editor
}

func (c *controller) openPasswordManagerGuide() {
	var win *core.Window
	win = c.openWindow(desktop.WindowOptions{Key: "password-manager-guide", Title: "密码管理器配置指南", Width: 700, Height: 600, Constraints: desktop.WindowConstraints{MinWidth: 420, MinHeight: 300}}, func(cx *core.Scope) core.Node {
		closeGuide := func() { win.Close() }
		cx.OnKeyWith("escape", core.KeyOptions{When: core.KeyAlways}, closeGuide)
		return box("flex-1 bg-background p-5 gap-3",
			core.Scroll{Class: "flex-1", Children: []core.Node{ui.TextView{TestID: "密码管理器文档", Markdown: passwordManagerGuide, OpenLinks: true}}},
			box("flex-row justify-end", button("关闭", false, nil, closeGuide)))
	})
}
