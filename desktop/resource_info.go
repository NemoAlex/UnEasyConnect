package main

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/nsgo-dev/nsgo/base"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/desktop"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"
	"uneasyconnect/internal/resourceinfo"
)

func (s *connection) closeResourceWindow() {
	if w := s.resourceWindow; w != nil {
		s.resourceWindow = nil
		w.Close()
	}
}

func (s *connection) clearResources() {
	s.resources = nil
	s.closeResourceWindow()
}

func (c *controller) resourcePanel(cx *core.Scope, path string, s *connection) core.Node {
	colors := ui.ColorsOf(cx)
	entries := s.resources
	cols := core.NewSignal(cx, 4)
	return core.View{
		Style: core.Style{
			Margin: core.Edges{Top: 2}, Padding: core.Edges{Top: 6},
			Borders: core.Edges{Top: 1},
		},
		StyleFunc: func() core.Style { return core.Style{BorderColor: colors.Line()} },
		OnLayout:  func(b core.Bounds) { cols.Set(max(1, int(b.Size.Width+6)/150)) },
		Children: []core.Node{core.Dynamic(func(cx *core.Scope) core.Node {
			columns := cols.Get()
			n := min(len(entries), 2*columns)
			header := sectionHeading(cx, lucide.LayoutGrid(), "资源信息", len(entries))
			if n == 0 {
				return box("gap-1", header, text("VPN 服务器未下发可显示的资源", "text-xs text-text-muted"))
			}
			header.Children = append(header.Children, sectionAction(cx, "显示更多", lucide.AppWindow, func() {
				c.showResourceInfo(cx.CurrentWindow(), path, s)
			}))
			panel := box("gap-1.5", header)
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
	var detailNode core.Node = core.Text{Content: detail, MaxLines: 1, Style: core.Style{FontSize: 11}, StyleFunc: textColor(tint)}
	if link != "" {
		detailNode = core.View{
			Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 3, MinWidth: core.Pt(0)},
			Children: []core.Node{
				core.Text{Content: detail, MaxLines: 1, Style: core.Style{FlexGrow: 1, FlexShrink: core.Shrink(1), MinWidth: core.Pt(0), FontSize: 11}, StyleFunc: textColor(tint)},
				tintedIcon(lucide.ArrowUpRight, 11, colors.Accent),
			},
		}
	}
	tile := core.View{
		TestID: "资源单元", Selectable: link == "",
		Style: core.Style{Padding: core.Symmetric(4, 8), CornerRadius: 6, BorderWidth: 1, Gap: 1},
		StyleFunc: func() core.Style {
			st := core.Style{Background: colors.Inset(), BorderColor: colors.Line()}
			if e.Reason != "" {
				st.BorderColor = ui.Alpha(colors.Danger(), 0.22)
			} else if link != "" {
				st.GroupStyle = &core.GroupStyle{
					Hover:  &core.Style{Background: ui.Mix(colors.Inset(), colors.Accent(), 0.08), BorderColor: ui.Alpha(colors.Accent(), 0.42)},
					Active: &core.Style{Background: ui.Mix(colors.Inset(), colors.Accent(), 0.14), BorderColor: ui.Alpha(colors.Accent(), 0.55)},
				}
			}
			return st
		},
		Children: []core.Node{
			core.Text{Content: name, MaxLines: 1, Style: core.Style{FontSize: 12, FontWeight: ui.Medium}},
			detailNode,
		},
	}
	var trigger core.Node = tile
	if link != "" {
		trigger = base.Link{
			Label: name, Href: e.BrowserURL,
			Style:     core.Style{Group: "tile", Cursor: core.CursorPointer, CornerRadius: 6},
			StyleFunc: func() core.Style { return core.Style{FocusVisible: ui.FocusRing(1)} },
			Children:  []core.Node{tile},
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
	colors := ui.ColorsOf(cx)
	search := core.NewSignal(cx, "")
	searchRef := &core.Ref{}
	focused := core.NewSignal(cx, false)
	page := core.NewSignal(cx, 0)
	filtered := core.NewMemoFunc(cx, func() []resourceinfo.Entry { return resourceinfo.Filter(entries, search.Get()) }, slices.Equal[[]resourceinfo.Entry])
	const pageSize = 30
	searchBar := core.View{
		Style: core.Style{
			Height: core.Pt(32), CornerRadius: ui.RadiusControl, BorderWidth: 1,
			Direction: core.Row, AlignItems: core.AlignCenter, Padding: core.Edges{Left: 10, Right: 5}, Gap: 8,
		},
		StyleFunc: func() core.Style {
			st := core.Style{Background: colors.Field(), BorderColor: colors.FieldBorder()}
			if focused.Get() {
				st.BorderColor = colors.Accent()
				st.Shadows = []core.BoxShadow{{Spread: 2, Color: ui.Alpha(colors.Accent(), 0.16)}}
			}
			return st
		},
		Children: []core.Node{
			tintedIcon(lucide.Search, 14, colors.Faint),
			base.Input{
				AutoFocus: true, Ref: searchRef, Label: "搜索资源", TestID: "搜索资源",
				Placeholder: "搜索名称、分组、类型、地址或端口", NoAutoCorrect: true,
				Value: search.Get, OnChange: func(v string) { page.Set(0); search.Set(v) },
				OnFocus: func() { focused.Set(true) }, OnBlur: func() { focused.Set(false) },
				Style: core.Style{FlexGrow: 1, FlexShrink: core.Shrink(1), FlexBasis: core.Pt(0), MinWidth: core.Pt(0), Height: core.Pt(28), FontSize: 13},
				StyleFunc: func() core.Style {
					return core.Style{
						Color: colors.Text(), PlaceholderColor: colors.Faint(),
						SelectionColor: cx.Palette().Selection, CaretColor: colors.Accent(),
					}
				},
			},
			core.Show{
				When: func() bool { return search.Get() != "" },
				Then: func(*core.Scope) core.Node {
					return ui.Button{
						Label: "清空资源搜索", TestID: "清空资源搜索", Icon: lucide.X, IconSize: 13, Side: 22,
						Variant: ui.ButtonGhost, Tint: colors.Muted,
						OnPress: func() { page.Set(0); search.Set(""); searchRef.Focus() },
					}
				},
			},
		},
	}
	return box("flex-1 bg-background p-4 gap-3",
		searchBar,
		core.Dynamic(func(cx *core.Scope) core.Node {
			items := filtered.Get()
			if len(items) == 0 {
				msg := "没有匹配的资源"
				if len(entries) == 0 {
					msg = "VPN 服务器未下发可显示的资源"
				}
				return box("flex-1 items-center justify-center gap-2",
					tintedIcon(lucide.LayoutGrid, 22, colors.Faint),
					text(msg, "text-sm text-text-muted"))
			}
			pages := (len(items) + pageSize - 1) / pageSize
			i := min(page.Get(), pages-1)
			start, end := i*pageSize, min((i+1)*pageSize, len(items))
			rows := box("gap-2")
			for _, e := range items[start:end] {
				rows.Children = append(rows.Children, resourceRow(cx, e))
			}
			footer := core.View{
				Style: core.Style{
					Direction: core.Row, AlignItems: core.AlignCenter, Gap: 8,
					Padding: core.Edges{Top: 10}, Borders: core.Edges{Top: 1}, FlexShrink: core.NoShrink,
				},
				StyleFunc: func() core.Style { return core.Style{BorderColor: colors.Line()} },
				Children: []core.Node{
					text(fmt.Sprintf("第 %d–%d 项，共 %d 项", start+1, end, len(items)), "text-xs text-text-muted"),
					box("flex-1"),
				},
			}
			if len(items) > pageSize {
				footer.Children = append(footer.Children,
					text(fmt.Sprintf("第 %d / %d 页", i+1, pages), "text-xs text-text-muted"),
					button("上一页", false, func() bool { return i == 0 }, func() { page.Set(i - 1) }),
					button("下一页", false, func() bool { return end == len(items) }, func() { page.Set(i + 1) }))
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
	row := core.View{
		Style: core.Style{Padding: core.Symmetric(10, 12), Gap: 5, CornerRadius: 10, BorderCurve: core.BorderCurveContinuous, BorderWidth: 1},
		StyleFunc: func() core.Style {
			st := core.Style{BorderColor: colors.Border(), Background: colors.Surface(), Shadows: cardShadow(cx)}
			if e.Reason != "" {
				st.BorderColor = ui.Alpha(colors.Danger(), 0.28)
			}
			return st
		},
	}
	header := box("flex-row items-center gap-2",
		core.Text{Content: e.Name, Class: "flex-1 text-sm font-semibold", Selectable: core.SelectableOn})
	if e.Type != "" {
		header.Children = append(header.Children, listPill(cx, e.Type))
	}
	row.Children = append(row.Children, header)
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
		row.Children = append(row.Children, box("flex-row items-center gap-1",
			ui.Link{Text: label, Href: e.BrowserURL},
			tintedIcon(lucide.ArrowUpRight, 12, colors.Accent)))
	} else {
		if e.Address != "" {
			copied := core.NewSignal(cx, false)
			copySeq := 0
			addrRow := box("flex-row items-center gap-1.5",
				core.Text{Content: e.Address, Class: "text-sm font-mono", Selectable: core.SelectableOn},
				ui.Tooltip{
					TextFunc: func() string {
						if copied.Get() {
							return "已复制"
						}
						return "复制地址"
					},
					Trigger: ui.Button{
						Label: "复制地址",
						Icon: func() *core.SVG {
							if copied.Get() {
								return lucide.Check()
							}
							return lucide.Copy()
						},
						IconSize: 12, Side: 22, Variant: ui.ButtonGhost,
						Tint: func() core.Color {
							if copied.Get() {
								return colors.Up()
							}
							return colors.Muted()
						},
						OnPress: func() {
							cx.SetClipboard(e.Address)
							copySeq++
							seq := copySeq
							copied.Set(true)
							cx.AfterFunc(1800*time.Millisecond, func() {
								if seq == copySeq {
									copied.Set(false)
								}
							})
						},
					},
				})
			row.Children = append(row.Children, addrRow)
		}
		if e.Port != "" {
			row.Children = append(row.Children, core.Text{Content: "端口  " + e.Port, Class: "text-xs font-mono text-text-muted", Selectable: core.SelectableOn})
		}
	}
	if e.Reason != "" {
		row.Children = append(row.Children, box("flex-row items-center gap-1.5",
			tintedIcon(lucide.CircleAlert, 13, colors.Danger),
			text("不可用 · "+e.Reason, "text-xs text-danger")))
	}
	return row
}
