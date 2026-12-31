package main

import (
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/nsgo-dev/nsgo/base"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"

	"uneasyconnect/internal/client"
)

func (c *controller) showOverview() {
	c.overview.Set(true)
	c.open()
}

func (c *controller) editProfile(cx *core.Scope, path string) {
	if path == c.path {
		c.overview.Set(false)
		return
	}
	c.leave(cx, func() {
		if c.load(path) {
			c.overview.Set(false)
		}
	})
}

func (c *controller) overviewHeader(*core.Scope) core.Node {
	return core.View{
		Style:    core.Style{Padding: core.Edges{Left: 4}},
		Children: []core.Node{text("连接概览", "text-base font-semibold")},
	}
}

func (c *controller) overviewActions(cx *core.Scope) []core.Node {
	return []core.Node{
		ui.Button{Text: "全部日志", Icon: lucide.FileText, IconSize: 14, Variant: ui.ButtonOutline, OnPress: c.openLogs},
		core.Show{When: c.active, Then: func(*core.Scope) core.Node {
			return ui.Button{Text: "全部断开", Variant: ui.ButtonDanger, OnPress: func() { c.stopAll() }}
		}},
	}
}

type savedSummary struct {
	info    os.FileInfo
	summary profileSummary
}

func (s savedSummary) updated(path string) savedSummary {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return savedSummary{}
	}
	if s.info != nil && info.Size() == s.info.Size() && info.ModTime().Equal(s.info.ModTime()) && os.SameFile(info, s.info) {
		return s
	}
	f, err := client.OpenProfile(path)
	if err != nil {
		return savedSummary{}
	}
	return savedSummary{info, summarizeProfile(f)}
}

// The sidebar and overview share display data only. Keep the current draft
// live, and check other files for external edits when returning to the overview.
func (c *controller) profileSummaries(cx *core.Scope) func() map[string]profileSummary {
	var saved map[string]savedSummary
	// All unified profiles share one address, independent of their YAML files.
	gatewayListen := core.NewMemo(cx, func() string {
		c.refresh.Get()
		c.overview.Get()
		settings, err := client.LoadGatewaySettings(c.manager.GatewaySettingsPath)
		if err != nil {
			return ""
		}
		return settings.Listen
	})
	return core.NewMemoFunc(cx, func() map[string]profileSummary {
		c.refresh.Get()
		overview := c.overview.Get()
		next := make(map[string]savedSummary, len(c.paths))
		summaries := make(map[string]profileSummary, len(c.paths))
		for _, path := range c.paths {
			var summary profileSummary
			if path == c.path {
				summary = c.draftSummary.Get()
			} else {
				item, ok := saved[path]
				if !ok || overview {
					item = item.updated(path)
				}
				next[path] = item
				summary = item.summary
			}
			if summary.unified {
				summary.listen = gatewayListen.Get()
			}
			summaries[path] = summary
		}
		saved = next
		return summaries
	}, maps.Equal).Get
}

const (
	connectedHighlightHold     = 1800 * time.Millisecond
	connectedHighlightFade     = 900 * time.Millisecond
	disconnectGuardHold        = 300 * time.Millisecond
	disconnectGuardFade        = 700 * time.Millisecond
	disconnectGuardDuration    = disconnectGuardHold + disconnectGuardFade
	disconnectFadeDuration     = 550 * time.Millisecond
	disconnectCollapseDuration = 180 * time.Millisecond
)

// The overview rebuilds on updates from any session. Resume linear time and
// apply easing over the whole fade so a rebuild preserves both opacity and speed.
func fadeOpacity(cx *core.Scope, elapsed, duration time.Duration, from, to float64, curve core.Curve) *core.AnimatedStyle {
	if elapsed >= duration {
		return nil
	}
	delay := max(-elapsed, 0)
	elapsed = max(elapsed, 0)
	progress := core.NewAnimatedValue(cx, float64(elapsed)/float64(duration))
	opacity := core.Interpolate(progress, core.Interpolation{
		Input:  []float64{0, 1},
		Output: []float64{from, to},
		Easing: core.BezierEasing(curve),
	})
	cx.StartAnimation(core.Timing(progress, 1, core.TimingConfig{
		Delay: delay, Duration: duration - elapsed,
	}), nil)
	return &core.AnimatedStyle{Opacity: opacity}
}

func disconnectGuard(cx *core.Scope, s *connection) (*core.Signal[bool], *core.AnimatedStyle) {
	if s == nil || s.startedAt.IsZero() || s.state == "正在断开" || s.state == "已断开" {
		return nil, nil
	}
	age := max(cx.Now().Sub(s.startedAt), 0)
	remaining := disconnectGuardDuration - age
	if remaining <= 0 {
		return nil, nil
	}
	guarded := core.NewSignal(cx, true)
	cx.AfterFunc(remaining, func() { guarded.Set(false) })
	if cx.Env().ReduceMotion() {
		return guarded, nil
	}
	curve := core.Curve{X1: 0.4, Y1: 0, X2: 1, Y2: 1}
	return guarded, fadeOpacity(cx, age-disconnectGuardHold, disconnectGuardFade, 0, 1, curve)
}

func (c *controller) disconnectButton(cx *core.Scope, path string, s *connection, action string, minWidth core.Points) ui.Button {
	guarded, guardAnim := disconnectGuard(cx, s)
	btnStyle := core.Style{}
	if minWidth > 0 {
		btnStyle.MinWidth = core.Pt(minWidth)
	}
	if guardAnim != nil {
		btnStyle.Animated = guardAnim
		btnStyle.Disabled = &core.Style{Opacity: core.Alpha(1)}
	}
	return ui.Button{
		Text: action, Variant: ui.ButtonDanger,
		Style: btnStyle,
		Disabled: func() bool {
			c.changes.Get()
			return s.state == "正在断开" || s.state == "已断开" || (guarded != nil && guarded.Get())
		},
		OnPress: func() { c.stop(path) },
	}
}

func activeCardHighlight(cx *core.Scope, s *connection) *core.Signal[bool] {
	if s.state != "已连接" || s.connectedAt.IsZero() {
		return nil
	}
	age := max(cx.Now().Sub(s.connectedAt), 0)
	remaining := connectedHighlightHold - age
	if remaining <= 0 {
		return nil
	}
	highlight := core.NewSignal(cx, true)
	cx.AfterFunc(remaining, func() { highlight.Set(false) })
	return highlight
}

func (c *controller) overviewPane(cx *core.Scope, summaries map[string]profileSummary) core.Node {
	colors := ui.ColorsOf(cx)
	var prevLeaving map[string]struct{}
	return box("flex-1",
		core.Scroll{Class: "flex-1", Children: []core.Node{core.Dynamic(func(cx *core.Scope) core.Node {
			c.changes.Get()
			if !cx.Env().ReduceMotion() {
				for path := range prevLeaving {
					if c.leaving[path] == nil && c.sessions[path] == nil {
						cx.AnimateLayout(core.LayoutAnimation{
							Update: &core.LayoutTransition{Curve: core.LayoutEaseOut, Duration: disconnectCollapseDuration},
						})
						break
					}
				}
			}
			if len(c.leaving) == 0 {
				prevLeaving = nil
			} else {
				prevLeaving = make(map[string]struct{}, len(c.leaving))
				for path := range c.leaving {
					prevLeaving[path] = struct{}{}
				}
			}
			if len(c.paths) == 0 {
				return box("py-20 px-4 items-center justify-center gap-3",
					core.Image{Class: "size-16", Source: core.ImageSource{Data: appIcon}, ResizeMode: core.Contain},
					text("添加 VPN 配置", "text-lg font-semibold"),
					text("支持 EasyConnect、aTrust 与天融信 TopSAP，也可直接拖入 YAML 配置文件。", "text-xs text-text-muted"),
					box("flex-row gap-2 pt-2",
						button("新建配置", true, nil, func() { c.dialog.Set("新建配置") }),
						button("导入 YAML", false, nil, func() { c.pick(cx) })))
			}
			idleCount := 0
			list := box("px-4 py-3 gap-2.5")
			idle := core.View{
				TestID: "idle-profiles",
				Style: core.Style{
					CornerRadius: 12, BorderCurve: core.BorderCurveContinuous, BorderWidth: 1, Overflow: core.Hidden,
				},
				StyleFunc: func() core.Style {
					return core.Style{Background: colors.Surface(), BorderColor: colors.Border(), Shadows: cardShadow(cx)}
				},
			}
			for _, path := range c.orderedPaths.Get() {
				s := c.sessions[path]
				leaving := c.leaving[path]
				isLeaving := s == nil && leaving != nil
				if isLeaving {
					s = leaving.session
				}
				summary := summaries[path]
				if s == nil {
					idleCount++
					if len(idle.Children) > 0 {
						idle.Children = append(idle.Children, core.View{
							Style:     core.Style{Height: core.Pt(1), Margin: core.Edges{Left: 12, Right: 12}},
							StyleFunc: fillColor(colors.Line),
						})
					}
					idle.Children = append(idle.Children, c.idleProfileRow(cx, path, summary))
					continue
				}
				highlight := activeCardHighlight(cx, s)
				cardStyle := core.Style{
					CornerRadius: 12, BorderCurve: core.BorderCurveContinuous,
					BorderWidth: 1, Overflow: core.Hidden,
				}
				var leavingOpacity core.Opacity
				if isLeaving {
					age := cx.Now().Sub(leaving.endedAt)
					cardStyle.PointerEvents = core.PointerEventsNone
					if cx.Env().ReduceMotion() {
						leavingOpacity = core.Alpha(0.55)
					} else if anim := fadeOpacity(cx, age, disconnectFadeDuration, 1, 0, core.Ease); anim != nil {
						cardStyle.Animated = anim
					} else {
						leavingOpacity = core.Alpha(0)
					}
				} else if highlight != nil {
					cardStyle.Transition = core.Transition{
						Duration:   connectedHighlightFade,
						Easing:     core.EaseOut,
						Properties: core.TransitionBorder | core.TransitionShadow,
					}
				}
				card := core.View{
					TestID:   "session-card:" + path,
					Style:    cardStyle,
					Disabled: func() bool { return isLeaving },
					StyleFunc: func() core.Style {
						if isLeaving {
							return core.Style{
								Background:  colors.Surface(),
								BorderColor: colors.Border(),
								Shadows:     cardShadow(cx),
								Opacity:     leavingOpacity,
							}
						}
						if s.state != "已连接" {
							warn := colors.Warn()
							if cx.Dark() {
								return core.Style{
									Background:  colors.Surface(),
									BorderColor: ui.Alpha(warn, 0.48),
									Shadows:     cardShadow(cx),
								}
							}
							return core.Style{
								Background:  colors.Surface(),
								BorderColor: ui.Alpha(warn, 0.50),
								Shadows:     []core.BoxShadow{{Offset: core.Point{Y: 1}, Blur: 4, Color: ui.Alpha(warn, 0.12)}},
							}
						}
						if highlight != nil && highlight.Get() {
							up := colors.Up()
							return core.Style{
								Background:  colors.Surface(),
								BorderColor: ui.Alpha(up, 0.72),
								Shadows:     []core.BoxShadow{{Offset: core.Point{Y: 1}, Blur: 6, Color: ui.Alpha(up, 0.22)}},
							}
						}
						return core.Style{Background: colors.Surface(), BorderColor: colors.Border(), Shadows: cardShadow(cx)}
					},
					Children: []core.Node{c.activeProfileRow(cx, path, summary, s)},
				}
				change := s.pendingSwitch
				if change == nil {
					change = s.switching
				}
				if change != nil && s.state != "正在断开" {
					card.Children = append(card.Children, core.Text{Content: change.Previous().Label() + " → " + change.Label(), MaxLines: 1, Class: "px-3 pb-2 text-xs text-text-muted"})
				}
				if s.state == "已连接" || s.keepDetails {
					var body []core.Node
					if s.routeNotice != "" {
						tints := ui.TintsOf(cx)
						body = append(body, core.View{
							Style: core.Style{
								Direction: core.Row, AlignItems: core.AlignStart, Gap: 8,
								Margin:  core.Edges{Left: 12, Right: 12, Bottom: 8},
								Padding: core.Symmetric(6, 10), CornerRadius: 8, BorderWidth: 1,
							},
							StyleFunc: func() core.Style {
								return core.Style{
									Background:  tints.Warn(),
									BorderColor: ui.Alpha(colors.Warn(), 0.24),
								}
							},
							Children: []core.Node{
								core.View{
									Style:    core.Style{Padding: core.Edges{Top: 1}, FlexShrink: core.NoShrink},
									Children: []core.Node{tintedIcon(lucide.CircleAlert, 14, colors.Warn)},
								},
								core.Text{Content: s.routeNotice, Class: "flex-1 text-xs", Style: core.Style{LineHeight: 17}, Selectable: core.SelectableOn, StyleFunc: textColor(colors.Warn)},
							},
						})
					}
					if s.domains != nil && len(s.tunnel.DNS) > 0 {
						wide := core.NewSignal(cx, true)
						card.OnLayout = func(b core.Bounds) { wide.Set(b.Size.Width >= 680) }
						body = append(body, core.Dynamic(func(cx *core.Scope) core.Node {
							return c.sessionInfo(cx, path, s, wide.Get())
						}))
					} else if info := c.sessionInfo(cx, path, s, true); info != nil {
						body = append(body, info)
					}
					if s.tunnel.IP.IsValid() {
						body = append(body, tunnelDetails(cx, s))
					}
					if len(body) > 0 {
						if s.state == "已连接" {
							card.Children = append(card.Children, body...)
						} else {
							card.Children = append(card.Children, core.View{
								Style:    core.Style{PointerEvents: core.PointerEventsNone},
								Disabled: func() bool { return true },
								Children: body,
							})
						}
					}
				}
				list.Children = append(list.Children, card)
			}
			if idleCount > 0 {
				if idleCount < len(c.paths) {
					list.Children = append(list.Children, text(fmt.Sprintf("未连接 · %d", idleCount), "px-1 text-xs font-semibold text-text-muted"))
				}
				list.Children = append(list.Children, idle)
			}
			return list
		})}},
		core.Dynamic(func(cx *core.Scope) core.Node {
			if c.notice.Get() == "" {
				return nil
			}
			return core.View{
				Style: core.Style{
					Direction: core.Row, AlignItems: core.AlignCenter, Gap: 8,
					Padding: core.Symmetric(6, 16), Borders: core.Edges{Top: 1}, FlexShrink: core.NoShrink,
				},
				StyleFunc: func() core.Style {
					return core.Style{Background: colors.Inset(), BorderColor: colors.Line()}
				},
				Children: []core.Node{
					c.noticeStatus(cx),
					ui.Tooltip{Text: "关闭提示", Trigger: ui.Button{
						Label: "关闭提示", TestID: "关闭提示", Icon: lucide.X, IconSize: 13, Side: 22,
						Variant: ui.ButtonGhost, Tint: colors.Muted, OnPress: c.clearNotice,
					}},
				},
			}
		}))
}

func iconAction(label string, icon func() *core.SVG, click func()) core.Node {
	return ui.Tooltip{Text: label, Trigger: ui.Button{Icon: icon, Label: label, Variant: ui.ButtonGhost, OnPress: click}}
}

func isTransitionalState(state string) bool {
	switch state {
	case "连接中", "重连中", "正在断开", "切换认证域中", "正在修改密码", "重新登录中":
		return true
	}
	return false
}

func stateBadge(cx *core.Scope, state string) core.Node {
	colors, tints := ui.ColorsOf(cx), ui.TintsOf(cx)
	fg, bg := colors.Warn, tints.Warn
	switch state {
	case "已连接":
		fg, bg = colors.Up, tints.Up
	case "已断开":
		fg, bg = colors.Muted, colors.Inset
	}
	var indicator core.Node
	if isTransitionalState(state) {
		indicator = ui.Spinner{Size: 10, LineWidth: 1.6, Tint: fg}
	} else {
		indicator = core.View{
			Style:     core.Style{Width: core.Pt(6), Height: core.Pt(6), CornerRadius: ui.RadiusFull, FlexShrink: core.NoShrink},
			StyleFunc: fillColor(fg),
		}
	}
	return core.View{
		Style: core.Style{
			Direction: core.Row, AlignItems: core.AlignCenter, AlignSelf: core.AlignCenter,
			Gap: 5, Padding: core.Symmetric(2, 8), CornerRadius: ui.RadiusFull, FlexShrink: core.NoShrink,
		},
		StyleFunc: fillColor(bg),
		Children: []core.Node{
			indicator,
			styledText(state, 11.5, ui.Medium, fg),
		},
	}
}

func subtlePill(cx *core.Scope, label string) core.Node {
	return pillView(cx, styledText(label, 11.5, ui.Regular, ui.ColorsOf(cx).Muted))
}

func listPill(cx *core.Scope, label string) core.View {
	value := styledText(label, 11.5, ui.Regular, ui.ColorsOf(cx).Muted)
	// Keep the port or interface suffix visible when space is tight.
	value.MaxLines, value.EllipsizeMode = 1, core.EllipsizeHead
	value.AdjustsFontSizeToFit, value.MinimumFontScale = true, 0.85
	pill := pillView(cx, ui.Tooltip{Text: label, Trigger: value})
	pill.Style.MaxWidth = core.Pct(60)
	return pill
}

func pillView(cx *core.Scope, content core.Node) core.View {
	colors := ui.ColorsOf(cx)
	return core.View{
		Style: core.Style{
			Padding: core.Symmetric(2, 7), CornerRadius: 6, AlignSelf: core.AlignCenter, FlexShrink: core.NoShrink,
		},
		StyleFunc: fillColor(colors.Inset),
		Children:  []core.Node{content},
	}
}

type profileSummary struct {
	protocol, mode, gateway, listen string
	unified                         bool
}

func modeName(mode string) string {
	return map[string]string{"tun": "系统TUN", "unified_socks": "SOCKS5共享端口", "socks": "SOCKS5独立端口", "web": "网页应用"}[mode]
}

func summarizeProfile(f client.ProfileFile) profileSummary {
	var host string
	if u, err := url.Parse(f.VPN.Server); err == nil {
		host = u.Host
	}
	if f.VPN.Protocol == "ssh" {
		host = f.VPN.Server
	}
	p := profileSummary{
		protocol: protocolName(f.VPN.Protocol),
		mode:     modeName(f.Network.Mode),
		gateway:  host,
		unified:  f.Network.Mode == "unified_socks",
	}
	if f.Network.Mode == "socks" {
		p.listen = f.Network.SocksListen
	}
	return p
}

func (p profileSummary) label(s *connection) string {
	if s != nil {
		if s.protocol != "" {
			p.protocol = s.protocol
		}
		if s.mode != "" {
			p.mode = modeName(s.mode)
		} else if s.listen != "" {
			if p.mode != modeName("unified_socks") {
				p.mode = modeName("socks")
			}
		} else if s.tunnel.IP.IsValid() {
			p.mode = modeName("tun")
		}
	}
	if p.protocol == "" || p.mode == "" {
		return p.protocol + p.mode
	}
	return p.protocol + " · " + p.mode
}

func (p profileSummary) listLabel(s *connection) string {
	if s != nil {
		connected := s.state == "已连接" || s.keepDetails
		switch {
		case connected && s.listen != "":
			return socksLabel(p.label(s), s.listen)
		case s.tunnel.Interface != "" || s.tunnel.IP.IsValid():
			// A closing tunnel can outlive a change to the saved SOCKS5 profile.
			p.mode = modeName("tun")
			label := p.label(s)
			if connected && s.tunnel.Interface != "" {
				return label + " · " + s.tunnel.Interface
			}
			return label
		case connected && len(s.webApps) > 0:
			p.mode = "网页应用"
			return p.label(s)
		}
	}
	label := p.label(s)
	if p.listen != "" {
		return socksLabel(label, p.listen)
	}
	return label
}

func socksLabel(label, listen string) string {
	addr, err := netip.ParseAddrPort(listen)
	if err != nil || !addr.Addr().IsLoopback() {
		return label
	}
	if addr.Port() == 0 {
		return label + " · 自动"
	}
	return fmt.Sprintf("%s · %d", label, addr.Port())
}

func (c *controller) profileActions(cx *core.Scope, path string) core.Node {
	ref := &core.Ref{}
	label := c.name(path) + "的更多操作"
	return ui.Tooltip{Text: "更多操作", Trigger: ui.Button{
		Icon: lucide.Ellipsis, Label: label, TestID: label, Variant: ui.ButtonGhost, Ref: ref,
		OnPress: func() {
			ref.Measure(func(_, page core.Bounds, ok bool) {
				if ok {
					c.profileMenu(cx, path, page.Origin)
				}
			})
		},
	}}
}

const primaryActionWidth core.Points = 78

func activeIconTile(cx *core.Scope, state string) core.View {
	colors, tints := ui.ColorsOf(cx), ui.TintsOf(cx)
	fg, bg := colors.Warn, tints.Warn
	border := func() core.Color { return ui.Alpha(fg(), 0.24) }
	icon := lucide.Shield
	switch state {
	case "已连接":
		fg, bg = colors.Up, tints.Up
		icon = lucide.ShieldCheck
	case "已断开":
		fg, bg = colors.Muted, colors.Inset
		border = colors.Line
	}
	return core.View{
		Style: core.Style{
			Width: core.Pt(28), Height: core.Pt(28), CornerRadius: 8, BorderWidth: 1, FlexShrink: core.NoShrink,
			AlignItems: core.AlignCenter, JustifyContent: core.JustifyCenter,
		},
		StyleFunc: func() core.Style {
			return core.Style{
				Background:  bg(),
				BorderColor: border(),
			}
		},
		Children: []core.Node{tintedIcon(icon, 15, fg)},
	}
}

func (c *controller) activeProfileRow(cx *core.Scope, path string, summary profileSummary, s *connection) core.View {
	action := "断开连接"
	if s.pendingSwitch != nil || s.switching != nil {
		action = "取消切换"
	}
	row := box("flex-row items-center px-3 py-2 gap-2",
		activeIconTile(cx, s.state),
		core.Text{Content: c.name(path), MaxLines: 1, Class: "text-base font-semibold", Style: core.Style{FlexShrink: core.Shrink(1), MinWidth: core.Pt(56)}},
		stateBadge(cx, s.state))
	if label := summary.listLabel(s); label != "" {
		// Active rows also have a status badge, gateway and disconnect button.
		pill := listPill(cx, label)
		pill.Style.FlexShrink = core.Shrink(1)
		pill.Style.MinWidth = core.Pt(80)
		row.Children = append(row.Children, pill)
	}
	if s.gateway != "" {
		colors := ui.ColorsOf(cx)
		row.Children = append(row.Children, core.Text{
			Content: s.gateway, MaxLines: 1, Selectable: core.SelectableOn,
			Class:     "text-xs font-mono",
			Style:     core.Style{FlexShrink: core.Shrink(1), MinWidth: core.Pt(0)},
			StyleFunc: textColor(colors.Faint),
		})
	}
	const secondary = "opacity-60 hover:opacity-100 focus-within:opacity-100"
	row.Children = append(row.Children, box("flex-1"),
		box(secondary, iconAction("配置", lucide.Settings, func() { c.editProfile(cx, path) })),
		box(secondary, iconAction("日志", lucide.FileText, func() { c.showLogs(path) })),
		box(secondary, c.profileActions(cx, path)),
		c.disconnectButton(cx, path, s, action, primaryActionWidth))
	return row
}

func (c *controller) idleProfileRow(cx *core.Scope, path string, summary profileSummary) core.View {
	colors := ui.ColorsOf(cx)
	unsaved := func() bool { c.notice.Get(); return path == c.path && (c.dirty || c.file.Path == "") }
	titleRow := box("flex-row items-center gap-2 min-w-0",
		core.Text{Content: c.name(path), MaxLines: 1, Class: "text-sm font-medium", Style: core.Style{FlexShrink: core.Shrink(1)}})
	if label := summary.listLabel(nil); label != "" {
		titleRow.Children = append(titleRow.Children, listPill(cx, label))
	}
	titleRow.Children = append(titleRow.Children, core.Show{
		When: unsaved,
		Then: func(*core.Scope) core.Node {
			return ui.Badge{Text: "未保存", Variant: ui.BadgeWarn, Style: core.Style{AlignSelf: core.AlignCenter}}
		},
	})
	identity := box("flex-1 min-w-0 gap-0.5", titleRow)
	if summary.gateway != "" {
		identity.Children = append(identity.Children, core.Text{
			Content: summary.gateway, MaxLines: 1, Class: "text-xs font-mono",
			StyleFunc: textColor(colors.Faint),
		})
	}
	iconTile := core.View{
		Style: core.Style{
			Width: core.Pt(32), Height: core.Pt(32), CornerRadius: 8, BorderWidth: 1, FlexShrink: core.NoShrink,
			AlignItems: core.AlignCenter, JustifyContent: core.JustifyCenter,
		},
		StyleFunc: func() core.Style {
			return core.Style{Background: colors.Inset(), BorderColor: colors.Line()}
		},
		Children: []core.Node{tintedIcon(lucide.Shield, 15, colors.Muted)},
	}
	const secondary = "opacity-60 hover:opacity-100 focus-within:opacity-100"
	connectAction := core.Dynamic(func(*core.Scope) core.Node {
		disabled := unsaved()
		btn := ui.Button{
			Text: "连接", Variant: ui.ButtonPrimary,
			Style:    core.Style{MinWidth: core.Pt(primaryActionWidth)},
			Disabled: func() bool { return disabled },
			OnPress:  func() { c.connect(path) },
		}
		if disabled {
			return ui.Tooltip{Text: "请先保存配置后再连接", Trigger: btn}
		}
		return btn
	})
	actions := box("flex-row items-center gap-2",
		box(secondary, iconAction("配置", lucide.Settings, func() { c.editProfile(cx, path) })),
		box(secondary, iconAction("日志", lucide.FileText, func() { c.showLogs(path) })),
		box(secondary, c.profileActions(cx, path)),
		connectAction)
	row := box("flex-row items-center px-3 py-2.5 gap-2.5", iconTile, identity, actions)
	row.TestID = "idle-profile:" + path
	return row
}

func telemetryCell(cx *core.Scope, title string, value core.Node) core.View {
	colors := ui.ColorsOf(cx)
	return box("flex-1 min-w-0 gap-0.5",
		styledText(title, 11, ui.Regular, colors.Muted),
		value)
}

func (c *controller) sessionInfo(cx *core.Scope, path string, s *connection, inlineDomain bool) core.Node {
	colors := ui.ColorsOf(cx)
	var cells []core.Node
	monoVal := core.Style{FontFamily: ui.Mono, FontSize: 12.5, FontWeight: ui.Regular}
	if addr := s.listen; addr != "" {
		tints := ui.TintsOf(cx)
		copied := core.NewSignal(cx, false)
		copySeq := 0
		tint := func() core.Color {
			if copied.Get() {
				return colors.Up()
			}
			return colors.Accent()
		}
		copyBtn := ui.Tooltip{
			TextFunc: func() string {
				if copied.Get() {
					return "已复制"
				}
				return "复制代理地址"
			},
			Trigger: base.Button{
				Label: addr + " · 复制",
				OnPress: func(core.PressEvent) {
					cx.SetClipboard(addr)
					copySeq++
					seq := copySeq
					copied.Set(true)
					cx.AfterFunc(1800*time.Millisecond, func() {
						if seq == copySeq {
							copied.Set(false)
						}
					})
				},
				Style: core.Style{
					Direction: core.Row, AlignItems: core.AlignCenter, AlignSelf: core.AlignStart,
					Gap: 5, Padding: core.Symmetric(1, 5), Margin: core.Edges{Left: -5},
					CornerRadius: 5,
				},
				StyleFunc: func() core.Style {
					st := core.Style{
						Hover:        &core.Style{Background: colors.Hover()},
						Active:       &core.Style{Background: colors.Pressed()},
						FocusVisible: ui.FocusRing(1),
					}
					if copied.Get() {
						st.Background = tints.Up()
					}
					return st
				},
				Children: []core.Node{
					core.Text{Content: addr, MaxLines: 1, Style: monoVal, StyleFunc: textColor(tint)},
					core.Dynamic(func(*core.Scope) core.Node {
						if copied.Get() {
							return tintedIcon(lucide.Check, 12.5, colors.Up)
						}
						return tintedIcon(lucide.Copy, 12.5, colors.Accent)
					}),
				},
			},
		}
		cells = append(cells, telemetryCell(cx, "本地代理", copyBtn))
	} else if s.tunnel.IP.IsValid() {
		cells = append(cells, telemetryCell(cx, "共享网卡 · VPN 地址", box("flex-row items-center gap-1.5 min-w-0",
			ui.Tooltip{
				Text: s.tunnel.Interface, Style: core.Style{FlexShrink: core.Shrink(1), MinWidth: core.Pt(0)},
				Trigger: core.Text{Content: s.tunnel.Interface, MaxLines: 1, Style: monoVal},
			},
			text("·", "text-xs text-text-muted"),
			core.Text{Content: s.tunnel.IP.String(), MaxLines: 1, Selectable: core.SelectableOn, Style: monoVal})))
		if len(s.tunnel.DNS) > 0 {
			// Wrap between DNS servers, never in the middle of an address.
			dns := box("flex-row flex-wrap gap-x-3")
			for _, ip := range s.tunnel.DNS {
				dns.Children = append(dns.Children, core.Text{Content: ip.String(), Selectable: core.SelectableOn, Style: monoVal})
			}
			cells = append(cells, telemetryCell(cx, "DNS", dns))
		}
	}
	var domainRow core.Node
	if s.domains != nil {
		cell := c.domainCell(cx, path, s)
		if !inlineDomain {
			domainRow = cell
		} else {
			if len(cells) == 2 {
				cell.Style.MaxWidth = core.Pt(122)
				cells = []core.Node{cells[0], cell, cells[1]}
			} else {
				cells = append(cells, cell)
			}
		}
	}
	if !s.connectedAt.IsZero() {
		var clockText core.Text
		if !s.disconnectedAt.IsZero() {
			sec := int(max(s.disconnectedAt.Sub(s.connectedAt), 0) / time.Second)
			clockText = core.Text{Content: fmt.Sprintf("%02d:%02d:%02d", sec/3600, sec/60%60, sec%60), Style: monoVal}
		} else {
			start := s.connectedAt
			elapsed := core.NewSignal(cx, "")
			var tick func()
			tick = func() {
				sec := int(cx.Now().Sub(start) / time.Second)
				elapsed.Set(fmt.Sprintf("%02d:%02d:%02d", sec/3600, sec/60%60, sec%60))
				cx.AfterFunc(time.Second, tick)
			}
			tick()
			clockText = core.Text{ContentFunc: elapsed.Get, Style: monoVal}
		}
		clockText.Style.FontVariant = core.FontTabularNums
		clock := telemetryCell(cx, "在线时长", clockText)
		if len(cells) >= 2 {
			// Leave room for the adapter and DNS addresses when both are present.
			clock.Style.MaxWidth = core.Pt(80)
		}
		cells = append(cells, clock)
	}

	details := box("px-3 pb-2 gap-1.5")
	if len(cells) > 0 {
		strip := core.View{
			Style: core.Style{
				Direction: core.Row, AlignItems: core.AlignCenter, Gap: 12,
				Padding: core.Symmetric(5, 12), CornerRadius: 8, BorderWidth: 1,
			},
			StyleFunc: func() core.Style {
				return core.Style{Background: colors.Inset(), BorderColor: colors.Line()}
			},
		}
		for i, cell := range cells {
			if i > 0 {
				strip.Children = append(strip.Children, core.View{
					Style:     core.Style{Width: core.Pt(1), Height: core.Pt(26), FlexShrink: core.NoShrink},
					StyleFunc: fillColor(colors.Line),
				})
			}
			strip.Children = append(strip.Children, cell)
		}
		details.Children = append(details.Children, strip)
	}
	if domainRow != nil {
		details.Children = append(details.Children, box("flex-row px-3", domainRow))
	}
	if s.resources != nil {
		details.Children = append(details.Children, c.resourcePanel(cx, path, s))
	}
	if len(details.Children) == 0 {
		return nil
	}
	return details
}

func sectionAction(cx *core.Scope, label string, icon func() *core.SVG, press func()) ui.Button {
	muted := ui.ColorsOf(cx).Muted
	return ui.Button{
		Text: label, Icon: icon, IconSize: 12, Tint: muted, Variant: ui.ButtonGhost, Size: ui.SizeSmall,
		TextStyle: core.Style{FontSize: 11.5, FontWeight: ui.Regular, Color: muted()},
		OnPress:   press,
	}
}

func sectionHeading(cx *core.Scope, icon *core.SVG, title string, total int, actions ...core.Node) core.View {
	colors := ui.ColorsOf(cx)
	heading := box("flex-row items-center gap-2",
		core.Icon{SVG: icon, Class: "size-3.5 text-text-muted"},
		text(title, "text-xs font-semibold text-text-muted"))
	heading.Children = append(heading.Children, actions...)
	heading.Children = append(heading.Children, core.View{
		Style:     core.Style{Padding: core.Symmetric(1, 6), CornerRadius: 5, FlexShrink: core.NoShrink},
		StyleFunc: fillColor(colors.Inset),
		Children: []core.Node{core.Text{
			Content: fmt.Sprint(total), TestID: title + "数量",
			Style: core.Style{FontSize: 11, FontWeight: ui.Medium}, StyleFunc: textColor(colors.Muted),
		}},
	}, box("flex-1"))
	return heading
}

func tunnelDetails(cx *core.Scope, s *connection) core.Node {
	routes := s.tunnel.Routes
	const chipLimit = 30
	colors := ui.ColorsOf(cx)
	expanded := core.NewSignal(cx, s.expanded)
	copied := core.NewSignal(cx, false)
	copySeq := 0
	return core.Dynamic(func(cx *core.Scope) core.Node {
		var actions []core.Node
		if len(routes) > 0 {
			actions = append(actions, ui.Tooltip{
				TextFunc: func() string {
					if copied.Get() {
						return "已复制"
					}
					return "复制路由"
				},
				Trigger: ui.Button{
					Label: "复制路由",
					Icon: func() *core.SVG {
						if copied.Get() {
							return lucide.Check()
						}
						return lucide.Copy()
					},
					IconSize: 13, Side: 20, Variant: ui.ButtonGhost,
					Tint: func() core.Color {
						if copied.Get() {
							return colors.Up()
						}
						return colors.Muted()
					},
					OnPress: func() {
						lines := make([]string, len(routes))
						for i, r := range routes {
							lines[i] = r.String()
						}
						cx.SetClipboard(strings.Join(lines, "\n"))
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
		}
		heading := sectionHeading(cx, lucide.Route(), "系统路由", len(routes), actions...)
		open := expanded.Get()
		if len(routes) > 0 {
			label, icon := "展开全部", lucide.ChevronDown
			if open {
				label, icon = "收起", lucide.ChevronUp
			}
			heading.Children = append(heading.Children, sectionAction(cx, label, icon, func() {
				s.expanded = !s.expanded
				expanded.Set(s.expanded)
			}))
		}
		details := core.View{
			Style: core.Style{
				Margin: core.Edges{Left: 12, Right: 12, Bottom: 8}, Padding: core.Edges{Top: 4},
				Borders: core.Edges{Top: 1}, Gap: 4,
			},
			StyleFunc: func() core.Style { return core.Style{BorderColor: colors.Line()} },
			Children:  []core.Node{heading},
		}
		if open && len(routes) > 0 {
			if len(routes) <= chipLimit {
				details.Children = append(details.Children, routeChips(cx, routes))
			} else {
				details.Children = append(details.Children, core.View{
					Style: core.Style{
						Padding: core.Symmetric(5, 12), CornerRadius: 8, BorderWidth: 1,
					},
					StyleFunc: func() core.Style {
						return core.Style{Background: colors.Inset(), BorderColor: colors.Line()}
					},
					Children: []core.Node{routeGrid(routes)},
				})
			}
		}
		return details
	})
}

func routeChips(cx *core.Scope, routes []netip.Prefix) core.View {
	colors := ui.ColorsOf(cx)
	cols := 3
	if len(routes) == 4 {
		cols = 2
	}
	grid := core.View{Style: core.Style{Gap: 5}}
	for start := 0; start < len(routes); start += cols {
		row := core.View{Style: core.Style{Direction: core.Row, Gap: 6}}
		end := min(start+cols, len(routes))
		for _, route := range routes[start:end] {
			row.Children = append(row.Children, core.View{
				Style: core.Style{
					FlexGrow: 1, FlexShrink: core.Shrink(1), FlexBasis: core.Pt(0), MinWidth: core.Pt(0),
					Padding: core.Symmetric(3, 10), CornerRadius: 6, BorderWidth: 1,
				},
				StyleFunc: func() core.Style {
					return core.Style{Background: colors.Inset(), BorderColor: colors.Line()}
				},
				Children: []core.Node{core.Text{
					Content: route.String(), MaxLines: 1, Selectable: core.SelectableOn,
					Style: core.Style{FontFamily: ui.Mono, FontSize: 12},
				}},
			})
		}
		for pad := end - start; pad < cols; pad++ {
			row.Children = append(row.Children, core.View{
				Style: core.Style{FlexGrow: 1, FlexShrink: core.Shrink(1), FlexBasis: core.Pt(0), MinWidth: core.Pt(0)},
			})
		}
		grid.Children = append(grid.Children, row)
	}
	return grid
}

func routeGrid(routes []netip.Prefix) core.View {
	// Keep one selectable text node per column, even for large route tables.
	var columns [3][]string
	for len(routes) > 0 {
		width := min(len(columns), len(routes))
		if len(routes) == 4 {
			width = 2 // Finish with two pairs instead of a lone last entry.
		}
		for i, route := range routes[:width] {
			columns[i] = append(columns[i], route.String())
		}
		routes = routes[width:]
	}
	grid := box("flex-row gap-3")
	for _, lines := range columns {
		if len(lines) > 0 {
			grid.Children = append(grid.Children, core.Text{
				Content: strings.Join(lines, "\n"), Class: "flex-1 min-w-0 text-xs font-mono", Selectable: core.SelectableOn,
			})
		}
	}
	return grid
}
