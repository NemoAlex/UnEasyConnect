package main

import (
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/desktop"
	"github.com/nsgo-dev/nsgo/desktop/locales"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"
)

const appName = "UnEasyConnect"
const aboutTitle = "关于 " + appName

func (c *controller) showAbout() {
	c.openWindow(desktop.WindowOptions{
		Key: "about", Title: aboutTitle, Width: 360, Height: 288,
		Constraints: desktop.WindowConstraints{NoResize: true},
	}, func(cx *core.Scope) core.Node {
		cx.OnKeyWith("escape", core.KeyOptions{When: core.KeyAlways}, cx.CloseWindow)
		return box("flex-1 bg-background items-center justify-center p-6 gap-3",
			core.Image{Class: "size-20", Source: core.ImageSource{Data: appIcon}, ResizeMode: core.Contain},
			box("items-center gap-1",
				text(appName, "text-xl font-semibold"),
				core.Text{Content: "版本 " + currentVersion(), Class: "text-sm text-text-muted", Selectable: core.SelectableOn},
				text("开源跨平台 VPN 客户端", "text-xs text-text-muted")),
			ui.Link{Text: "github.com/" + githubRepo, Href: repositoryURL, Style: core.Style{AlignSelf: core.AlignCenter}},
			ui.Button{Text: "检查更新", Icon: lucide.RefreshCw, IconSize: 13.5, Variant: ui.ButtonOutline, OnPress: c.checkAndShowUpdate})
	})
}

// NSGo replaces the entire menu bar when overriding the standard About action.
func (c *controller) setMacMenu() {
	desktop.SetApplicationMenu(c.app, []desktop.MenuItem{
		{Label: appName, Items: []desktop.MenuItem{
			{Role: desktop.MenuAbout, Label: locales.AboutApp(c.app, appName), OnSelect: c.showAbout},
			{Label: "检查更新", OnSelect: c.checkAndShowUpdate}, {Separator: true},
			{Role: desktop.MenuHide, Label: locales.HideApp(c.app, appName)},
			{Role: desktop.MenuHideOthers}, {Role: desktop.MenuShowAll},
			{Separator: true},
			{Role: desktop.MenuQuit, Label: locales.QuitApp(c.app, appName)},
		}},
		{Label: locales.Edit(c.app), Items: []desktop.MenuItem{
			{Role: desktop.MenuUndo}, {Role: desktop.MenuRedo}, {Separator: true},
			{Role: desktop.MenuCut}, {Role: desktop.MenuCopy}, {Role: desktop.MenuPaste}, {Role: desktop.MenuSelectAll},
		}},
		{Role: desktop.MenuWindowMenu, Items: []desktop.MenuItem{
			{Role: desktop.MenuZoom}, {Separator: true}, {Role: desktop.MenuBringAllToFront},
		}},
	})
}
