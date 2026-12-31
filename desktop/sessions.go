package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/desktop"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"

	"uneasyconnect/desktop/internal/elevate"
	"uneasyconnect/internal/client"
	"uneasyconnect/internal/diagnostic"
	"uneasyconnect/internal/easyconnect"
	"uneasyconnect/internal/resourceinfo"
)

// The app thread owns the map and all connection display state.
type connection struct {
	resources           []resourceinfo.Entry
	resourceWindow      *core.Window
	domains             *client.DomainState
	pendingSwitch       *client.DomainSwitch // waiting for old session cleanup
	switching           *client.DomainSwitch // authenticating the selected domain
	webApps             []client.WebApplication
	state, listen, mode string
	protocol, gateway   string
	startedAt           time.Time
	connectedAt         time.Time
	disconnectedAt      time.Time
	keepDetails         bool
	expanded            bool
	tunnel              client.TunnelInfo
	routeNotice         string
	wasReady            bool
	cancel              context.CancelFunc
	done                chan struct{}
}

func (c *sessionState) active() bool { return c.status.Get() != "未连接" }
func (c *sessionState) updateStatus() {
	ready := 0
	for _, s := range c.sessions {
		if s.state == "已连接" {
			ready++
		}
	}
	status := "未连接"
	if ready > 0 {
		status = fmt.Sprintf("已连接 %d 个 VPN", ready)
	} else if len(c.sessions) > 0 {
		status = fmt.Sprintf("%d 个会话处理中", len(c.sessions))
	}
	c.status.Set(status)
	c.changes.Set(c.changes.GetUntracked() + 1)
}

func (c *controller) stop(path string) {
	if s := c.sessions[path]; s != nil {
		s.pendingSwitch = nil
		if s.state == "已连接" {
			s.keepDetails = true
			s.disconnectedAt = c.app.Now()
		}
		if s.keepDetails {
			s.closeResourceWindow()
		} else {
			s.clearResources()
		}
		s.state = "正在断开"
		s.cancel()
		c.updateStatus()
	}
}
func (c *controller) stopAll() []chan struct{} {
	var done []chan struct{}
	for path, s := range c.sessions {
		c.stop(path)
		done = append(done, s.done)
	}
	return done
}

func (c *controller) connect(path string) { c.connectDomain(path, nil) }

func (c *controller) connectDomain(path string, change *client.DomainSwitch) {
	if c.quitting || c.sessions[path] != nil || path == "" || (path == c.path && c.dirty) {
		return
	}
	if c.path == path {
		// A connection can replace the saved profile while a probe is open.
		c.editorRevision++
	}
	c.closeSessionError(path)
	c.clearLeaving(path)
	ctx, cancel := context.WithCancel(context.Background())
	s := &connection{state: "连接中", cancel: cancel, done: make(chan struct{})}
	if change != nil {
		s.switching = change
		s.state = "切换认证域中"
	} else {
		s.startedAt = c.app.Now()
	}
	ctx = client.WithProfileName(ctx, c.name(path))
	ctx = client.WithRouteNotice(ctx, func(message string) {
		c.app.Post(func() {
			if c.sessions[path] == s && s.state != "正在断开" {
				s.routeNotice = message
				c.changes.Set(c.changes.GetUntracked() + 1)
			}
		})
	})
	c.sessions[path] = s
	c.overview.Set(true)
	c.updateStatus()
	c.log(path, "========== 开始连接 ==========")
	go func() {
		defer close(s.done)
		defer cancel()
		reportCtx := c.reportContext(ctx, path)
		err := c.manager.ObserveDomain(reportCtx, path, sessionWriter{c, path}, func(event client.ConnectionEvent) {
			c.app.Post(func() { c.handleConnectionEvent(s, event) })
		}, change)
		c.app.Post(func() {
			if c.sessions[path] == s {
				c.finished(path, err)
			}
		})
	}()
}

func (c *controller) startLeaving(path string, s *connection) {
	c.clearLeaving(path)
	if c.quitting || s == nil {
		return
	}
	now := c.app.Now()
	snapshot := &connection{
		state:    "已断开",
		protocol: s.protocol,
		mode:     s.mode,
		gateway:  s.gateway,
		listen:   s.listen,
		tunnel:   client.TunnelInfo{Interface: s.tunnel.Interface},
	}
	if s.state == "已连接" || s.keepDetails {
		snapshot.keepDetails = true
		snapshot.connectedAt = s.connectedAt
		snapshot.disconnectedAt = s.disconnectedAt
		if snapshot.disconnectedAt.IsZero() {
			snapshot.disconnectedAt = now
		}
		snapshot.tunnel = s.tunnel
		snapshot.tunnel.DNS = slices.Clone(s.tunnel.DNS)
		snapshot.tunnel.Routes = slices.Clone(s.tunnel.Routes)
		snapshot.expanded = s.expanded
		snapshot.domains = s.domains
		snapshot.resources = slices.Clone(s.resources)
		snapshot.webApps = slices.Clone(s.webApps)
		snapshot.routeNotice = s.routeNotice
	}
	l := &leavingSession{
		session: snapshot,
		endedAt: now,
	}
	l.stop = c.app.AfterFunc(disconnectFadeDuration, func() {
		if c.leaving[path] != l {
			return
		}
		delete(c.leaving, path)
		c.changes.Set(c.changes.GetUntracked() + 1)
	})
	c.leaving[path] = l
}

func (c *controller) handleConnectionEvent(s *connection, event client.ConnectionEvent) {
	if !c.applyEvent(s, event, c.app.Now()) {
		return
	}
	if event.Ready {
		c.recordProfileActivity(event.Path)
	}
	c.updateStatus()
}

func (c *controller) finished(path string, err error) {
	s := c.sessions[path]
	if errors.Is(err, elevate.ErrCanceled) {
		c.log(path, err.Error())
		s.state = "正在断开"
		err = nil
	}
	delete(c.sessions, path)
	removing := c.pendingDelete == path
	if removing {
		c.pendingDelete = ""
		defer c.restartAfterUpdate()
	}
	if !c.quitting && !(removing && err == nil) && !(s.pendingSwitch != nil && err == nil) {
		c.startLeaving(path, s)
	}
	s.clearResources()
	c.updateStatus()
	// One pair of markers spans all automatic retries of this session.
	_, registration := errors.AsType[easyconnect.HIDRegistrationStatus](err)
	if err != nil {
		c.log(path, err.Error())
	}
	reason := "已断开"
	switch {
	case s.pendingSwitch != nil && err == nil:
		reason = "切换认证域"
	case registration:
		reason = "设备登记"
	case err != nil && s.state == "正在断开":
		reason = "断开时出错"
	case err != nil && s.wasReady:
		reason = "异常断开"
	case err != nil:
		reason = "连接失败"
	case s.state == "正在断开" && !s.wasReady:
		reason = "已取消连接"
	case s.state == "正在断开":
		reason = "主动断开"
	}
	c.log(path, "========== 连接结束 · "+reason+" ==========")
	if err != nil {
		if removing {
			c.setNotice(noticeError, "删除失败："+err.Error())
			c.open()
		} else if s.switching != nil && s.state != "正在断开" && !registration {
			c.showDomainError(path, primaryError(err), s.switching)
		} else if !registration {
			c.showSessionError(path, reason, primaryError(err))
		}
		return
	}
	if removing {
		c.remove(path)
	} else if s.pendingSwitch != nil {
		// Manager.ConnectDomain has returned, including all deferred resource cleanup.
		c.connectDomain(path, s.pendingSwitch)
	}
}

type sessionWriter struct {
	c    *controller
	path string
}

func (w sessionWriter) Write(b []byte) (int, error) {
	line := strings.TrimSpace(string(b))
	w.c.app.Post(func() { w.c.log(w.path, line) })
	return len(b), nil
}

func (c *controller) log(path, line string) {
	entry := time.Now().Format("15:04:05") + "  [" + c.name(path) + "] " + line
	c.appendLog(path, entry)
}

func (c *logState) appendLog(path, entry string) {
	appendEntry := func(old string) string {
		if old != "" {
			old += "\n"
		}
		lines := strings.Split(old+entry, "\n")
		return strings.Join(lines[max(0, len(lines)-100):], "\n")
	}
	c.history[path] = appendEntry(c.history[path])
	c.logs.Set(appendEntry(c.logs.GetUntracked()))
}

func (c *controller) reportContext(ctx context.Context, path string) context.Context {
	ctx = diagnostic.WithVersion(ctx, currentVersion())
	// Each connection or probe gets its own sink, starting with session.start.
	var header string
	return diagnostic.WithSink(ctx, func(line string) {
		c.app.Post(func() {
			if header == "" {
				header = line
			}
			c.recordReport(path, reportLine{header, line})
		})
	})
}

type reportLine struct{ header, text string }

// Restore a session's header once if it scrolled out of the bounded history.
// The combined report can contain interleaved sessions with different protocols.
func reportText(entries []reportLine) string {
	seen := make(map[string]bool)
	lines := make([]string, 0, len(entries))
	for _, entry := range entries {
		if !seen[entry.header] {
			if entry.header != entry.text {
				lines = append(lines, entry.header)
			}
			seen[entry.header] = true
		}
		lines = append(lines, entry.text)
	}
	return strings.Join(lines, "\n")
}

// Reports have their own bounded history. Raw output, including errors that
// look like DEBUG lines, must never enter the shareable clipboard payload.
func (c *logState) recordReport(path string, line reportLine) {
	for _, key := range []string{"", path} {
		lines := append(c.reports[key], line)
		if len(lines) > 500 {
			lines = lines[len(lines)-500:]
		}
		c.reports[key] = lines
	}
	c.reportVersion.Set(c.reportVersion.GetUntracked() + 1)
}

func (c *controller) openLogs() { c.showLogs("") }
func (c *controller) showLogs(path string) {
	title := "会话日志"
	if path != "" {
		title += " · " + c.name(path)
	}
	c.openWindow(desktop.WindowOptions{
		Key: "logs" + path, Title: title, Width: 680, Height: 420,
		Constraints: desktop.WindowConstraints{MinWidth: 520, MinHeight: 300},
	}, func(cx *core.Scope) core.Node {
		colors := ui.ColorsOf(cx)
		cx.OnKeyWith("escape", core.KeyOptions{When: core.KeyAlways}, cx.CloseWindow)
		scroll := &core.Ref{}
		debugView := core.NewSignal(cx, false)
		copied := core.NewSignal(cx, false)
		copySeq := 0
		report := core.NewMemo(cx, func() string { c.reportVersion.Get(); return reportText(c.reports[path]) })
		hasContent := core.NewMemo(cx, func() bool {
			if debugView.Get() {
				return report.Get() != ""
			}
			log := c.logs.Get()
			if path != "" {
				log = c.history[path]
			}
			return log != ""
		})
		content := core.NewMemo(cx, func() string {
			if debugView.Get() {
				if v := report.Get(); v != "" {
					return v
				}
				return "连接后将在这里显示 DEBUG 诊断记录"
			}
			log := c.logs.Get()
			if path != "" {
				log = c.history[path]
			}
			if log == "" {
				return "暂无会话记录"
			}
			return log
		})
		cx.Effect(func() {
			content.Get()
			// Scroll after the updated text has been laid out.
			cx.RequestAnimationFrame(func(time.Time) { scroll.ScrollToEnd(false) })
		})
		tabs := ui.Tabs[bool]{Label: "日志类型", Value: debugView.Get, OnChange: debugView.Set, Options: []ui.Option[bool]{{Value: false, Label: "会话记录"}, {Value: true, Label: "DEBUG"}}}
		copyReport := ui.Button{
			Text: "复制报障日志", Variant: ui.ButtonPrimary,
			Icon: func() *core.SVG {
				if copied.Get() {
					return lucide.Check()
				}
				return lucide.Copy()
			},
			IconSize: 14,
			Disabled: func() bool { return report.Get() == "" },
			OnPress: func() {
				cx.SetClipboard(report.Get())
				copySeq++
				seq := copySeq
				copied.Set(true)
				cx.AfterFunc(2*time.Second, func() {
					if seq == copySeq {
						copied.Set(false)
					}
				})
			},
		}
		status := core.Text{
			Class:     "flex-1 text-xs",
			StyleFunc: func() core.Style { return core.Style{Color: colors.Up()} },
			ContentFunc: func() string {
				if copied.Get() {
					return "已复制 DEBUG 日志"
				}
				return ""
			},
		}
		toolbar := core.View{
			Style: core.Style{
				Direction: core.Row, AlignItems: core.AlignCenter, Gap: 12,
				Padding: core.Symmetric(10, 16), Borders: core.Edges{Bottom: 1}, FlexShrink: core.NoShrink,
			},
			StyleFunc: func() core.Style {
				return core.Style{Background: colors.Surface(), BorderColor: colors.Line()}
			},
			Children: []core.Node{tabs, status, copyReport},
		}
		return box("flex-1 bg-background", toolbar, core.Scroll{
			Ref: scroll, TestID: "session-logs",
			Style:     core.Style{FlexGrow: 1, FlexShrink: core.Shrink(1), MinHeight: core.Pt(0), Padding: core.All(16)},
			StyleFunc: fillColor(colors.Inset),
			Children: []core.Node{core.Text{
				ContentFunc: content.Get, Selectable: core.SelectableOn,
				Style: core.Style{FontFamily: ui.Mono, FontSize: 12, LineHeight: 19},
				StyleFunc: func() core.Style {
					if !hasContent.Get() {
						return core.Style{Color: colors.Muted()}
					}
					return core.Style{Color: colors.Code()}
				},
			}},
		})
	})
}

func (c *controller) editorHeader(cx *core.Scope) core.Node {
	c.changes.Get()
	c.refresh.Get()
	c.notice.Get()
	path := c.path
	s := c.sessions[path]
	name := c.name(path)
	row := box("flex-1 flex-row items-center gap-2 min-w-0",
		iconAction("返回连接概览", lucide.ArrowLeft, func() { c.overview.Set(true) }),
		ui.Tooltip{
			Text: name, Style: core.Style{FlexShrink: core.Shrink(1), MinWidth: core.Pt(0)},
			Trigger: core.Text{Content: name, MaxLines: 1, Class: "text-base font-semibold"},
		})
	row.Style.Padding.Left = 6
	if label := summarizeProfile(c.file).label(s); label != "" {
		// The SOCKS5 address and native window controls both take header space.
		// Keep the name and status visible first. The sidebar also shows this summary.
		wide := core.NewSignal(cx, false)
		row.OnLayout = func(b core.Bounds) { wide.Set(b.Size.Width >= 352) }
		row.Children = append(row.Children, core.Show{When: wide.Get, Then: func(cx *core.Scope) core.Node {
			return subtlePill(cx, label)
		}})
	}
	if s != nil {
		row.Children = append(row.Children, stateBadge(cx, s.state))
	} else if c.dirty {
		row.Children = append(row.Children, box("justify-center", ui.Badge{Text: "未保存", Variant: ui.BadgeWarn}))
	}
	return row
}

func (c *controller) editorActions(cx *core.Scope) core.Node {
	c.changes.Get()
	c.refresh.Get()
	path := c.path
	s := c.sessions[path]
	row := box("flex-row items-center gap-2")
	if s != nil {
		if addr := s.listen; addr != "" {
			colors := ui.ColorsOf(cx)
			copied := core.NewSignal(cx, false)
			copySeq := 0
			row.Children = append(row.Children, ui.Button{
				Variant: ui.ButtonSecondary,
				Icon: func() *core.SVG {
					if copied.Get() {
						return lucide.Check()
					}
					return lucide.Copy()
				},
				IconSize: 13,
				Tint: func() core.Color {
					if copied.Get() {
						return colors.Up()
					}
					return colors.Muted()
				},
				TextFunc: func() string {
					if copied.Get() {
						return addr + " · 已复制"
					}
					return addr + " · 复制"
				},
				OnPress: func() {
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
			})
		}
	}
	row.Children = append(row.Children,
		ui.Button{Text: "日志", Icon: lucide.FileText, IconSize: 14, Variant: ui.ButtonOutline, OnPress: func() { c.showLogs(path) }})
	if s != nil {
		row.Children = append(row.Children, c.disconnectButton(cx, path, s, "断开连接", 0))
	} else {
		row.Children = append(row.Children, button("连接", true, func() bool { c.notice.Get(); return c.dirty || c.file.Path == "" }, func() { c.connect(path) }))
	}
	return row
}
