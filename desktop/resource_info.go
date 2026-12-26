package main

import (
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/nsgo-dev/nsgo/base"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/desktop"
	"github.com/nsgo-dev/nsgo/icons/lucide"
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

func (c *controller) resourcePanel(cx *core.Scope, path string, s *connection) core.Node {
	entries := s.resources
	cols := core.NewSignal(cx, 4)
	return core.View{
		OnLayout: func(b core.Bounds) { cols.Set(max(1, int(b.Size.Width+6)/150)) },
		Children: []core.Node{core.Dynamic(func(cx *core.Scope) core.Node {
			columns := cols.Get()
			n := min(len(entries), 2*columns)
			header := sectionHeading(cx, lucide.LayoutGrid(), "资源信息", len(entries))
			if n == 0 {
				return box("gap-1", header, text("网关未下发可显示的资源", "text-xs text-text-muted"))
			}
			header.Children = append(header.Children, sectionAction(cx, "显示更多", lucide.AppWindow, func() {
				c.showResourceInfo(cx.CurrentWindow(), path, s)
			}))
			panel := box("gap-1", header)
			for i := 0; i < n; i += columns {
				row := core.View{Style: core.Style{Direction: core.Row, Gap: 6}}
				for j := i; j < i+columns; j++ {
					cell := box("flex-1 min-w-0")
					if j < n {
						cell.Children = []core.Node{resourceTile(cx, entries[j])}
					}
					row.Children = append(row.Children, cell)
				}
				panel.Children = append(panel.Children, row)
			}
			return panel
		})},
	}
}

func resourceTile(cx *core.Scope, e resourceinfo.Entry) core.Node {
	colors := ui.ColorsOf(cx)
	name := e.Name
	if name == "" {
		name = e.Address
	}
	detail, tint := e.Address, colors.Muted
	link := resourceLinkLabel(e)
	switch {
	case e.Reason != "":
		detail, tint = "不可用 · "+e.Reason, colors.Danger
	case link != "":
		detail, tint = link, colors.Accent
	case e.Port != "":
		detail += " · " + e.Port
	case detail == "":
		detail = e.Type
	}
	tile := core.View{
		TestID: "资源单元", Selectable: link == "",
		Style:     core.Style{Padding: core.Symmetric(4, 8), CornerRadius: 6, BorderWidth: 1, Gap: 1},
		StyleFunc: func() core.Style { return core.Style{Background: colors.Inset(), BorderColor: colors.Line()} },
		Children: []core.Node{
			core.Text{Content: name, MaxLines: 1, Style: core.Style{FontSize: 12, FontWeight: ui.Medium}},
			core.Text{Content: detail, MaxLines: 1, Style: core.Style{FontSize: 11}, StyleFunc: ui.Colored(tint)},
		},
	}
	var trigger core.Node = tile
	if link != "" {
		trigger = base.Link{
			Label: name, Href: e.BrowserURL, Style: core.Style{Cursor: core.CursorPointer},
			Children: []core.Node{tile},
		}
	}
	return ui.Tooltip{Text: name + " · " + detail, Trigger: trigger}
}

func (c *controller) showResourceInfo(parent *core.Window, path string, s *connection) {
	if c.quitting || c.sessions[path] != s || s.state != "已连接" || s.resources == nil {
		return
	}
	entries := s.resources
	var w *core.Window
	w = c.openWindow(desktop.WindowOptions{
		Parent: parent,
		Key:    "resources:" + path, Title: "资源信息 · " + c.name(path), Width: 740, Height: 560,
		Constraints: desktop.WindowConstraints{MinWidth: 520, MinHeight: 360},
	}, func(cx *core.Scope) core.Node {
		desktop.SetWindowLevel(cx, desktop.WindowLevelFloating)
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
