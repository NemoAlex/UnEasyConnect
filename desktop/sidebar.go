package main

import (
	"strings"

	"github.com/nsgo-dev/nsgo/base"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"

	"uneasyconnect/internal/client"
	"uneasyconnect/internal/config"
)

func statusDot(cx *core.Scope, state func() string) core.Node {
	colors, tints := ui.ColorsOf(cx), ui.TintsOf(cx)
	return core.View{
		Style: core.Style{
			Width: core.Pt(14), Height: core.Pt(14), CornerRadius: ui.RadiusFull,
			AlignItems: core.AlignCenter, JustifyContent: core.JustifyCenter,
		},
		StyleFunc: func() core.Style {
			switch state() {
			case "已连接":
				return core.Style{Background: tints.Up()}
			case "":
				return core.Style{}
			default:
				return core.Style{Background: tints.Warn()}
			}
		},
		Children: []core.Node{core.View{
			Style: core.Style{Width: core.Pt(8), Height: core.Pt(8), CornerRadius: ui.RadiusFull},
			StyleFunc: func() core.Style {
				switch state() {
				case "已连接":
					return core.Style{Background: colors.Up()}
				case "":
					return core.Style{Background: ui.Alpha(colors.Faint(), 0.55)}
				default:
					return core.Style{Background: colors.Warn()}
				}
			},
		}},
	}
}

func windowsSidebarBrand(cx *core.Scope) core.Node {
	// SidebarActions follows a flexible spacer. Anchor the brand to the leading edge.
	return core.View{
		Style: core.Style{
			Position: core.Absolute, Left: core.Pt(14), Top: core.Pt(0), Bottom: core.Pt(0),
			Direction: core.Row, AlignItems: core.AlignCenter, Gap: 10, PointerEvents: core.PointerEventsNone,
		},
		Children: []core.Node{
			core.Image{TestID: "应用图标", Class: "size-6", Source: core.ImageSource{Data: appIcon}, ResizeMode: core.Contain},
			styledText(appName, 15, ui.Semibold, ui.ColorsOf(cx).Text),
		},
	}
}

func (c *controller) sidebarContent(cx *core.Scope, summaries func() map[string]profileSummary) []core.Node {
	search := core.NewSignal(cx, "")
	showSearch := core.NewSignal(cx, false)
	searchRef := &core.Ref{}
	sortRef := &core.Ref{}
	colors := ui.ColorsOf(cx)
	toggleSearch := func() {
		next := !showSearch.GetUntracked()
		if !next {
			search.Set("")
		}
		showSearch.Set(next)
	}
	cx.OnKeyWith("mod+f", core.KeyOptions{When: core.KeyAlways}, func() {
		if c.dialog.GetUntracked() != "" {
			return
		}
		if !showSearch.GetUntracked() {
			showSearch.Set(true)
		} else {
			searchRef.Focus()
		}
	})
	sectionActions := box("flex-row items-center gap-0.5",
		ui.Tooltip{Text: "配置排序", Trigger: ui.Button{
			Label: "配置排序", TestID: "配置排序", Icon: lucide.ArrowUpDown, IconSize: 14, Side: 24,
			Variant: ui.ButtonGhost, Tint: colors.Muted, Ref: sortRef,
			OnPress: func() {
				sortRef.Measure(func(_, page core.Bounds, ok bool) {
					if ok {
						c.profileSortMenu(cx, core.Point{X: page.Origin.X, Y: page.Origin.Y + page.Size.Height})
					}
				})
			},
		}},
		ui.Tooltip{Text: "搜索配置", Trigger: ui.Button{
			Label: "切换搜索", TestID: "切换搜索", Icon: lucide.Search, IconSize: 14, Side: 24, Variant: ui.ButtonGhost,
			Tint: func() core.Color {
				if showSearch.Get() {
					return colors.Accent()
				}
				return colors.Muted()
			},
			OnPress: toggleSearch,
		}},
		ui.Tooltip{Text: "新建配置", Trigger: ui.Button{
			Label: "添加配置", TestID: "添加配置", Icon: lucide.Plus, IconSize: 15, Side: 24, Variant: ui.ButtonGhost,
			Tint:    colors.Muted,
			OnPress: func() { c.leave(cx, func() { c.dialog.Set("新建配置") }) },
		}})
	overviewItem := core.View{
		Style: core.Style{Padding: core.Edges{Left: 10, Right: 10, Bottom: 10}, FlexShrink: core.NoShrink},
		Children: []core.Node{base.Button{
			Label: "连接概览", Selected: func() bool { c.refresh.Get(); return c.overview.Get() },
			OnPress: func(core.PressEvent) { c.overview.Set(true) },
			Style: core.Style{
				Direction: core.Row, AlignItems: core.AlignCenter, Gap: 8,
				MinHeight: core.Pt(32), Padding: core.Symmetric(0, 8), CornerRadius: 8, Cursor: core.CursorDefault,
			},
			StyleFunc: func() core.Style {
				return core.Style{
					Selected:     &core.Style{Background: ui.Alpha(colors.Text(), 0.1)},
					Hover:        &core.Style{Background: colors.Hover()},
					FocusVisible: ui.FocusRing(-2),
				}
			},
			Children: []core.Node{
				tintedIcon(lucide.LayoutDashboard, 16, colors.Accent),
				core.Text{
					Content: "连接概览", MaxLines: 1,
					Style:     core.Style{FlexGrow: 1, FlexShrink: core.Shrink(1), MinWidth: core.Pt(0), FontSize: 13},
					StyleFunc: textColor(colors.Text),
				},
			},
		}},
	}
	profilesHeader := core.View{
		Style: core.Style{
			Direction: core.Row, AlignItems: core.AlignCenter, FlexShrink: core.NoShrink,
			Padding: core.Edges{Left: 10, Right: 14, Bottom: 2},
		},
		Children: []core.Node{
			core.Text{
				Content: "我的配置", MaxLines: 1, Role: core.RoleHeader,
				Style:     core.Style{FlexGrow: 1, FlexShrink: core.Shrink(1), MinWidth: core.Pt(0), FontSize: 12.5, FontWeight: ui.Semibold, Padding: core.Symmetric(3, 8)},
				StyleFunc: textColor(colors.Muted),
			},
			sectionActions,
		},
	}
	return []core.Node{
		overviewItem,
		profilesHeader,
		core.Show{
			When: showSearch.Get,
			Then: func(cx *core.Scope) core.Node {
				focused := core.NewSignal(cx, false)
				cx.OnKeyWith("escape", core.KeyOptions{When: core.KeyAlways, FocusWithin: searchRef}, toggleSearch)
				return core.View{
					Style: core.Style{Padding: core.Edges{Top: 4, Right: 10, Bottom: 6, Left: 10}, FlexShrink: core.NoShrink},
					Children: []core.Node{core.View{
						Style: core.Style{
							Height: core.Pt(28), CornerRadius: ui.RadiusControl, BorderWidth: 1,
							Direction: core.Row, AlignItems: core.AlignCenter, Padding: core.Edges{Left: 8, Right: 4}, Gap: 6,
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
							tintedIcon(lucide.Search, 13, colors.Faint),
							base.Input{
								AutoFocus: true, Label: "搜索配置", TestID: "搜索配置", Placeholder: "筛选配置名称…",
								NoAutoCorrect: true, Ref: searchRef, Value: search.Get, OnChange: search.Set,
								OnFocus: func() { focused.Set(true) }, OnBlur: func() { focused.Set(false) },
								Style: core.Style{FlexGrow: 1, FlexShrink: core.Shrink(1), FlexBasis: core.Pt(0), MinWidth: core.Pt(0), Height: core.Pt(26), FontSize: 12.5},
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
										Label: "清空搜索", TestID: "清空搜索", Icon: lucide.X, IconSize: 12, Side: 20,
										Variant: ui.ButtonGhost, Tint: colors.Muted,
										OnPress: func() { search.Set(""); searchRef.Focus() },
									}
								},
							},
						},
					}},
				}
			},
		},
		ui.Sidebar{
			Selected: func() string {
				c.refresh.Get()
				if c.overview.Get() {
					return ""
				}
				return c.path
			},
			OnSelect: func(id string) {
				c.editProfile(cx, id)
			},
			SectionsFunc: func() []ui.SidebarSection {
				c.refresh.Get()
				query := ""
				if showSearch.Get() {
					query = strings.TrimSpace(strings.ToLower(search.Get()))
				}
				profiles := ui.SidebarSection{}
				for _, path := range c.orderedPaths.Get() {
					name := c.name(path)
					if query != "" && !strings.Contains(strings.ToLower(name), query) {
						continue
					}
					p := path
					content := core.Func(func(itemScope *core.Scope) core.Node {
						stateOf := func() string {
							c.changes.Get()
							if s := c.sessions[p]; s != nil {
								return s.state
							}
							return ""
						}
						moreRef := &core.Ref{}
						selectedItem := func() bool {
							c.refresh.Get()
							return !c.overview.Get() && c.path == p
						}
						summary := core.NewMemo(itemScope, func() string {
							c.changes.Get()
							return summaries()[p].listLabel(c.sessions[p])
						})
						title := core.View{
							Style: core.Style{
								Direction: core.Row, AlignItems: core.AlignCenter, Gap: 6,
							},
							Children: []core.Node{
								core.Text{
									ContentFunc: func() string { c.refresh.Get(); return c.name(p) },
									MaxLines:    1,
									Style:       core.Style{FlexGrow: 1, FlexShrink: core.Shrink(1), MinWidth: core.Pt(0), FontSize: 13, LineHeight: 18},
									StyleFunc:   textColor(colors.Text),
								},
								core.Dynamic(func(*core.Scope) core.Node {
									if state := stateOf(); state != "" && state != "已连接" {
										return styledText(state, 11, ui.Medium, colors.Warn)
									}
									return nil
								}),
							},
						}
						details := core.View{
							Style: core.Style{FlexGrow: 1, FlexShrink: core.Shrink(1), MinWidth: core.Pt(0), Gap: 2},
							Children: []core.Node{
								title,
								ui.Tooltip{
									TextFunc: summary.Get,
									Trigger: core.Text{
										ContentFunc: summary.Get,
										MaxLines:    1, EllipsizeMode: core.EllipsizeHead,
										AdjustsFontSizeToFit: true, MinimumFontScale: 0.85,
										Style:     core.Style{FontSize: 11.5, LineHeight: 15},
										StyleFunc: textColor(colors.Muted),
									},
								},
							},
						}
						more := core.Show{
							When: selectedItem,
							Then: func(*core.Scope) core.Node {
								return ui.Tooltip{
									Text: "配置操作",
									Trigger: ui.Button{
										Label: "配置更多操作", TestID: "配置更多操作",
										Icon: lucide.Ellipsis, IconSize: 15, Side: 24,
										Variant: ui.ButtonGhost, Ref: moreRef,
										OnPress: func() {
											moreRef.Measure(func(_, page core.Bounds, ok bool) {
												if ok {
													c.profileMenu(cx, p, page.Origin)
												}
											})
										},
									},
								}
							},
						}
						return core.View{
							Style: core.Style{
								FlexGrow: 1, FlexShrink: core.Shrink(1), MinWidth: core.Pt(0),
								Direction: core.Row, AlignItems: core.AlignCenter, Gap: 8,
								Padding: core.Symmetric(6, 0),
							},
							Children: []core.Node{
								core.View{
									Style:    core.Style{Width: core.Pt(16), AlignItems: core.AlignCenter, JustifyContent: core.JustifyCenter, FlexShrink: core.NoShrink},
									Children: []core.Node{statusDot(itemScope, stateOf)},
								},
								details,
								more,
							},
						}
					})
					item := ui.SidebarItem{
						ID:       p,
						Text:     name,
						TextFunc: func() string { c.refresh.Get(); return c.name(p) },
						Content:  content,
					}
					profiles.Items = append(profiles.Items, item)
				}
				if query != "" && len(profiles.Items) == 0 {
					profiles.Note = styledText("没有匹配的配置", 12, ui.Regular, colors.Muted)
				} else if len(c.paths) == 0 {
					profiles.Note = styledText("暂无配置", 12, ui.Regular, colors.Faint)
				}
				return []ui.SidebarSection{profiles}
			},
		},
	}
}

func (c *controller) sidebarFooter(cx *core.Scope) []core.Node {
	more := &core.Ref{}
	colors := ui.ColorsOf(cx)
	version := currentVersion()
	if cx.Env().OS() != core.OSWindows {
		version = appName + " " + version
	}
	return []core.Node{core.View{
		Style: core.Style{
			FlexGrow: 1, FlexShrink: core.Shrink(1), MinWidth: core.Pt(0),
			Direction: core.Row, AlignItems: core.AlignCenter, Gap: 2,
			Padding: core.Edges{Top: 8, Left: 6, Right: 2}, Borders: core.Edges{Top: 1},
		},
		StyleFunc: func() core.Style {
			return core.Style{BorderColor: colors.Line()}
		},
		Children: []core.Node{
			core.Text{
				Content: version, MaxLines: 1,
				Style:     core.Style{FlexGrow: 1, FlexShrink: core.Shrink(1), MinWidth: core.Pt(0), FontSize: 11.5},
				StyleFunc: textColor(colors.Faint),
			},
			core.Dynamic(c.updateIcon),
			ui.Tooltip{Text: "更多操作", Trigger: ui.Button{
				Label: "更多操作", TestID: "更多操作", Icon: lucide.Ellipsis, IconSize: 16, Side: 26, Variant: ui.ButtonGhost, Ref: more,
				OnPress: func() {
					more.Measure(func(_, page core.Bounds, ok bool) {
						if ok {
							c.more(cx, page.Origin)
						}
					})
				},
			}},
		},
	}}
}

func (c *controller) modal(cx *core.Scope) core.Node {
	kind := c.dialog.Get()
	if kind == "" {
		return nil
	}
	closeDialog := func() { c.dialog.Set("") }
	panel := ui.Dialog{Title: kind, Open: func() bool { return c.dialog.Get() == kind }, OnOpenChange: func(open bool, _ base.Reason) {
		if !open {
			closeDialog()
		}
	}}
	cancel := button("取消", false, nil, closeDialog)
	if kind == localDataDialog {
		return c.localDataPanel(cx, panel)
	}
	if kind == gatewayDialog {
		return c.gatewaySettingsDialog(cx, panel, cancel)
	}
	if strings.HasPrefix(kind, "字段来源 · ") {
		return c.sourceDialog(cx, panel, cancel)
	}
	path := c.dialogPath
	if kind == "删除配置" {
		label := "删除"
		message := "确定删除「" + c.name(path) + "」及其本地存储数据？"
		if c.sessions[path] != nil {
			label = "断开并删除"
			message = "「" + c.name(path) + "」正在使用。将先断开连接，再删除配置及其本地存储数据。"
		}
		panel.Description = message
		panel.Footer = []core.Node{cancel, ui.Button{Text: label, Variant: ui.ButtonDanger, OnPress: func() {
			closeDialog()
			if c.pendingDelete != "" {
				return
			}
			if c.sessions[path] != nil {
				c.pendingDelete = path
				c.stop(path)
				return
			}
			c.remove(path)
		}}}
	} else {
		name := ""
		if kind == "重命名" {
			name = c.name(path)
		}
		if kind == "创建副本" {
			name = c.name(path) + " 副本"
		}
		warning := core.NewSignal(cx, "")
		protocol, mode := core.NewSignal(cx, "easyconnect"), core.NewSignal(cx, "tun")
		submit := func() {
			name = strings.TrimSpace(name)
			except := ""
			if kind == "重命名" {
				except = path
			}
			if err := c.validName(name, except); err != nil {
				warning.Set(err.Error())
				return
			}
			switch kind {
			case "重命名":
				c.app.Storage().SetItem("name:"+path, name)
				c.redraw()
			case "创建副本":
				f, err := client.OpenProfile(path)
				if err != nil {
					warning.Set(err.Error())
					return
				}
				// A copy needs its own routing identity, even when the
				// original overrides the default through a YAML source.
				f.Network.UnifiedID = ""
				delete(f.Sources, "network.unified_id")
				f.Path = ""
				c.add(name, f)
				c.save()
			default:
				var f client.ProfileFile
				f.VPN.Protocol = protocol.Get()
				f.Network.Mode = mode.Get()
				f.Network.DNS.Mode = defaultDNSMode(f.Network.Mode)
				if f.VPN.Protocol == "ssh" {
					f.Network.DNS.Mode = "disabled"
					f.Network.Routes.Mode = "manual"
				}
				if f.Network.Mode == "socks" {
					f.Network.SocksListen = "127.0.0.1:1081"
				}
				f.Connection.Timeout = "15s"
				c.add(name, f)
				c.rulesDraft.dnsFollowsMode = true
			}
			closeDialog()
		}
		panel.Children = append(panel.Children, ui.Input{
			AutoFocus: true, Label: "配置名称", TestID: "配置名称", Placeholder: "配置名称", DefaultValue: name,
			OnChange: func(s string) { name = s; warning.Set("") },
			OnSubmit: func(s string) { name = s; submit() },
		})
		if kind == "新建配置" {
			panel.Style.Width = core.Pt(550)
			panel.Children = append(panel.Children, section(
				choiceRow("VPN 类型", protocol.Get, func(p string) {
					protocol.Set(p)
					if !config.SupportsUnified(p, "") && mode.Get() == "unified_socks" {
						mode.Set("socks")
					}
				}, nil, "easyconnect", "EasyConnect", "atrust", "aTrust", "topsec", "TopSAP", "ssh", "SSH 隧道"),
				core.Dynamic(func(*core.Scope) core.Node {
					return choiceRow("接入模式", mode.Get, mode.Set, nil, accessModes(config.SupportsUnified(protocol.Get(), ""))...)
				}),
				core.Dynamic(func(*core.Scope) core.Node { return protocolAccessHint(protocol.Get(), mode.Get()) })))
		}
		panel.Children = append(panel.Children, dialogWarning(cx, warning))
		panel.Footer = []core.Node{cancel, button("确定", true, nil, submit)}
	}
	return panel
}
