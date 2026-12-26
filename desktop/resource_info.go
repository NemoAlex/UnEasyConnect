package main

import (
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/desktop"
	"github.com/nsgo-dev/nsgo/ui"
	"uneasyconnect/internal/resourceinfo"
)

func (s *connection) clearResources() {
	s.resources = nil
	if w := s.resourceWindow; w != nil {
		s.resourceWindow = nil
		w.Close()
	}
}

func (c *controller) resourceButton(path string, s *connection) ui.Button {
	return ui.Button{
		Text: "资源信息", Variant: ui.ButtonOutline,
		Style:   core.Style{MinWidth: core.Pt(88), FlexShrink: core.NoShrink},
		OnPress: func() { c.showResourceInfo(path, s) },
	}
}

func (c *controller) showResourceInfo(path string, s *connection) {
	if c.quitting || c.sessions[path] != s || s.state != "已连接" || s.resources == nil {
		return
	}
	entries := s.resources
	var w *core.Window
	w = c.openWindow(desktop.WindowOptions{
		Key: "resources:" + path, Title: "资源信息 · " + c.name(path), Width: 740, Height: 560,
		Constraints: desktop.WindowConstraints{MinWidth: 520, MinHeight: 360},
	}, func(cx *core.Scope) core.Node {
		cx.Cleanup(func() {
			if s.resourceWindow == w {
				s.resourceWindow = nil
			}
		})
		cx.OnKeyWith("escape", core.KeyOptions{When: core.KeyAlways}, cx.CloseWindow)
		return resourceInfoView(cx, entries)
	})
	s.resourceWindow = w
}

func resourceInfoView(cx *core.Scope, entries []resourceinfo.Entry) core.Node {
	search := core.NewSignal(cx, "")
	page := core.NewSignal(cx, 0)
	filtered := core.NewMemoFunc(cx, func() []resourceinfo.Entry { return resourceinfo.Filter(entries, search.Get()) }, slices.Equal[[]resourceinfo.Entry])
	const pageSize = 30
	return box("flex-1 bg-background p-4 gap-3",
		ui.Input{AutoFocus: true, Label: "搜索资源", TestID: "搜索资源", Placeholder: "搜索名称、分组、类型、地址或端口", Value: search.Get, OnChange: func(v string) { page.Set(0); search.Set(v) }},
		core.Dynamic(func(cx *core.Scope) core.Node {
			items := filtered.Get()
			if len(items) == 0 {
				msg := "没有匹配的资源"
				if len(entries) == 0 {
					msg = "网关未下发可显示的资源"
				}
				return box("flex-1 items-center justify-center", text(msg, "text-sm text-text-muted"))
			}
			i := min(page.Get(), (len(items)-1)/pageSize)
			start, end := i*pageSize, min((i+1)*pageSize, len(items))
			rows := box("gap-2")
			for _, e := range items[start:end] {
				rows.Children = append(rows.Children, resourceRow(cx, e))
			}
			footer := box("flex-row gap-2 items-center", text(fmt.Sprintf("第 %d–%d 项，共 %d 项", start+1, end, len(items)), "text-xs text-text-muted"), box("flex-1"))
			if len(items) > pageSize {
				footer.Children = append(footer.Children, button("上一页", false, func() bool { return i == 0 }, func() { page.Set(i - 1) }), button("下一页", false, func() bool { return end == len(items) }, func() { page.Set(i + 1) }))
			}
			return box("flex-1 gap-3", core.Scroll{Class: "flex-1", Children: []core.Node{rows}}, footer)
		}))
}

func resourceLinkLabel(e resourceinfo.Entry) string {
	if e.Reason != "" || e.BrowserURL == "" {
		return ""
	}
	u, err := url.Parse(e.BrowserURL)
	if err != nil || u.User != nil || u.Hostname() == "" {
		return ""
	}
	switch u.Scheme {
	case "https":
		return strings.TrimSuffix(u.Host, ":443")
	case "http":
		return strings.TrimSuffix(u.Host, ":80")
	default:
		return ""
	}
}

func resourceRow(cx *core.Scope, e resourceinfo.Entry) core.Node {
	colors := ui.ColorsOf(cx)
	row := core.View{Style: core.Style{Padding: core.Symmetric(10, 12), Gap: 5, CornerRadius: 8, BorderWidth: 1}, StyleFunc: func() core.Style { return core.Style{BorderColor: colors.Line(), Background: colors.Inset()} }}
	row.Children = append(row.Children, box("flex-row items-center gap-2",
		core.Text{Content: e.Name, Class: "flex-1 text-sm font-semibold", Selectable: core.SelectableOn}, listPill(cx, e.Type)))
	var tags []string
	for _, v := range []string{e.Group, e.Service, e.Protocol} {
		if v != "" {
			tags = append(tags, v)
		}
	}
	if len(tags) > 0 {
		row.Children = append(row.Children, text(strings.Join(tags, "  ·  "), "text-xs text-text-muted"))
	}
	if label := resourceLinkLabel(e); label != "" {
		row.Children = append(row.Children, ui.Link{Text: label, Href: e.BrowserURL})
	} else {
		if e.Address != "" {
			row.Children = append(row.Children, core.Text{Content: e.Address, Class: "text-sm font-mono", Selectable: core.SelectableOn})
		}
		if e.Port != "" {
			row.Children = append(row.Children, core.Text{Content: "端口  " + e.Port, Class: "text-xs font-mono", Selectable: core.SelectableOn})
		}
	}
	if e.Reason != "" {
		row.Children = append(row.Children, text("不可用 · "+e.Reason, "text-xs text-danger"))
	}
	return row
}
