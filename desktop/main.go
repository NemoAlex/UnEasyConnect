package main

import (
	"context"
	"embed"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/nsgo-dev/nsgo"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/desktop"
	"github.com/nsgo-dev/nsgo/ui"
	"uneasyconnect/desktop/internal/elevate"
	"uneasyconnect/internal/client"
	"uneasyconnect/internal/resourceinfo"
)

//go:embed assets/Icon.png
var appIcon []byte

//go:embed assets/Tray*.png assets/TrayColor*.svg
var trayAssets embed.FS

type trayFrame struct {
	png []byte
	svg *core.SVG
}

func trayImages(os core.OS) (idle, left, right, connected trayFrame) {
	read := func(file string) []byte {
		data, err := trayAssets.ReadFile("assets/Tray" + file)
		if err != nil {
			panic(err)
		}
		return data
	}
	frame := func(name string) trayFrame {
		if os == core.OSMacOS {
			return trayFrame{png: read(name + ".png")}
		}
		f := trayFrame{png: read("Color" + name + ".png")}
		if os == core.OSWindows {
			f.svg = core.MustParseSVG(read("Color" + name + ".svg"))
		}
		return f
	}
	return frame("Idle"), frame("Busy"), frame("BusyRight"), frame("Connected")
}

func main() {
	if elevate.RunHelper(os.Args[1:]) {
		return
	}
	nsgo.Run(App, nsgo.HideDock(), nsgo.InstanceKey("io.github.nemoalex.uneasyconnect"))
}

type noticeTone uint8

const (
	noticeInfo noticeTone = iota
	noticeSuccess
	noticeWarn
	noticeError
)

type controller struct {
	theme                     *core.Theme
	sourceKey                 string
	drafts                    gatewayDrafts
	sshAdvanced               *core.Signal[bool]
	updates                   *core.Signal[updateState]
	updateContext             context.Context
	installDone               <-chan struct{}
	openWindows               int
	errorWindows              map[string]*core.Window
	seconds                   string
	proxy                     proxyForm
	app                       *core.Scope
	file                      client.ProfileFile
	draftSummary              *core.Signal[profileSummary]
	path, dir, pendingDelete  string
	dialogPath                string
	rulesDraft                networkDraft
	paths                     []string
	dialog                    *core.Signal[string]
	dirty                     bool
	editorRevision            uint64
	advanced                  *core.Signal[bool]
	suspendedFingerprint      string
	pinChanged                *core.Signal[int]
	refresh                   *core.Signal[int]
	overview                  *core.Signal[bool]
	status, notice, logs, tab *core.Signal[string]
	noticeTone                noticeTone
	manager                   client.Manager
	sessions                  map[string]*connection
	history                   map[string]string
	reports                   map[string][]reportLine
	reportVersion             *core.Signal[int]
	changes                   *core.Signal[int]
	quitting                  bool
}

func (c *controller) setNotice(tone noticeTone, msg string) {
	c.noticeTone = tone
	c.notice.Set(msg)
}

func (c *controller) clearNotice() {
	c.noticeTone = noticeInfo
	c.notice.Set("")
}

func App(app *core.Scope) {
	dir, err := os.UserConfigDir()
	if err != nil {
		panic(err)
	}
	c := start(app, filepath.Join(dir, "UnEasyConnect", "profiles"))
	c.watchUpdates()
}

func appTheme() *core.Theme {
	t := core.DefaultTheme()

	// Cool slate light palette matching the redesigned desktop chrome.
	t.Light.Background = core.RGB(0xffffff)
	t.Light.Surface = core.RGB(0xffffff)
	t.Light.SurfaceHover = core.RGBA(0x0f172a, 0.055)
	t.Light.SurfacePressed = core.RGBA(0x0f172a, 0.10)
	t.Light.Border = core.RGBA(0x0f172a, 0.11)
	t.Light.Text = core.RGB(0x1c2430)
	t.Light.TextMuted = core.RGB(0x5c6878)
	t.Light.Accent = core.RGB(0x007aff)
	t.Light.AccentHover = core.RGB(0x0066d6)
	t.Light.AccentPressed = core.RGB(0x0056b8)
	t.Light.AccentText = core.RGB(0xffffff)
	t.Light.Success = core.RGB(0x059669)
	t.Light.Warning = core.RGB(0xd97706)
	t.Light.Danger = core.RGB(0xc43d48)
	t.Light.Selection = core.RGBA(0x007aff, 0.20)
	t.Light.Focus = core.RGBA(0x007aff, 0.50)
	t.Light.Scrollbar = core.RGBA(0x0f172a, 0.24)
	for name, col := range map[string]core.Color{
		"inset":       core.RGB(0xf4f5f7),
		"raised":      core.RGB(0xffffff),
		"field":       core.RGB(0xffffff),
		"fieldBorder": core.RGBA(0x0f172a, 0.14),
		"line":        core.RGBA(0x0f172a, 0.075),
		"faint":       core.RGB(0x8a95a5),
		"accentFill":  core.RGB(0x007aff),
		"light":       core.RGB(0x1c2430),
		"onLight":     core.RGB(0xffffff),
		"track":       core.RGBA(0x0f172a, 0.20),
		"knob":        core.RGB(0xffffff),
		"code":        core.RGB(0x1c2430),
		"info":        core.RGB(0x0891b2),
		"down":        core.RGB(0xc43d48),
	} {
		t.Light.SetColor(name, col)
	}

	// Matching cool charcoal dark palette.
	t.Dark.Background = core.RGB(0x222327)
	t.Dark.Surface = core.RGB(0x282a2f)
	t.Dark.SurfaceHover = core.RGBA(0xffffff, 0.06)
	t.Dark.SurfacePressed = core.RGBA(0xffffff, 0.10)
	t.Dark.Border = core.RGBA(0xffffff, 0.10)
	t.Dark.Text = core.RGB(0xeceef2)
	t.Dark.TextMuted = core.RGB(0x98a1b0)
	t.Dark.Accent = core.RGB(0x2f92ff)
	t.Dark.AccentHover = core.RGB(0x4ba1ff)
	t.Dark.AccentPressed = core.RGB(0x1d7ee8)
	t.Dark.AccentText = core.RGB(0xffffff)
	t.Dark.Success = core.RGB(0x34d399)
	t.Dark.Warning = core.RGB(0xfbbf24)
	t.Dark.Danger = core.RGB(0xf2848c)
	t.Dark.Selection = core.RGBA(0x2f92ff, 0.24)
	t.Dark.Focus = core.RGBA(0x2f92ff, 0.70)
	t.Dark.Scrollbar = core.RGBA(0xffffff, 0.28)
	for name, col := range map[string]core.Color{
		"inset":       core.RGB(0x1c1e22),
		"raised":      core.RGB(0x33363d),
		"field":       core.RGB(0x1c1e22),
		"fieldBorder": core.RGBA(0xffffff, 0.14),
		"line":        core.RGBA(0xffffff, 0.07),
		"faint":       core.RGB(0x6c7482),
		"accentFill":  core.RGB(0x2f92ff),
		"light":       core.RGB(0xeceef2),
		"onLight":     core.RGB(0x18191c),
		"track":       core.RGBA(0xffffff, 0.24),
		"knob":        core.RGB(0xf5f5f5),
		"code":        core.RGB(0xeceef2),
		"info":        core.RGB(0x64d2ff),
		"down":        core.RGB(0xf2848c),
	} {
		t.Dark.SetColor(name, col)
	}
	return t
}

func start(app *core.Scope, dir string) *controller {
	desktop.SetShutdownMode(app, desktop.ShutdownOnExplicit)
	theme := appTheme()
	app.SetTheme(theme)
	updateContext, cancelUpdates := context.WithCancel(app.Context())
	c := &controller{
		app:           app,
		theme:         theme,
		updates:       core.NewSignal(app, updateState{}),
		updateContext: updateContext,
		errorWindows:  make(map[string]*core.Window),
		sessions:      make(map[string]*connection),
		history:       make(map[string]string),
		reports:       make(map[string][]reportLine),
		reportVersion: core.NewSignal(app, 0),
		changes:       core.NewSignal(app, 0),
		advanced:      core.NewSignal(app, false),
		sshAdvanced:   core.NewSignal(app, false),
		pinChanged:    core.NewSignal(app, 0),
		refresh:       core.NewSignal(app, 0),
		draftSummary:  core.NewSignal(app, profileSummary{}),
		overview:      core.NewSignal(app, true),
		status:        core.NewSignal(app, "未连接"),
		notice:        core.NewSignal(app, ""),
		logs:          core.NewSignal(app, ""),
		tab:           core.NewSignal(app, "VPN 网关"),
		dialog:        core.NewSignal(app, ""),
	}
	app.OnQuit(func(ctx context.Context) {
		cancelUpdates()
		if c.installDone != nil {
			select {
			case <-c.installDone:
			case <-ctx.Done():
			}
		}
	})
	var pool elevate.Pool
	c.manager.AcquireTUN = pool.Acquire
	c.manager.OnDomainSaveError = func(path, message string) {
		app.Post(func() { c.setNotice(noticeError, c.name(path)+" · "+message) })
	}
	c.manager.OnDomainSaved = func(apply func(*client.ProfileFile) bool) {
		app.Post(func() {
			if c.dirty || !apply(&c.file) {
				return
			}
			c.editorRevision++
			c.setNotice(noticeSuccess, "已记住认证域")
			c.redraw()
		})
	}
	c.manager.OnDomains = func(path string, d *client.DomainState) {
		app.Post(func() {
			if s := c.sessions[path]; s != nil && s.state != "正在断开" {
				s.domains = d
			}
		})
	}
	c.manager.OnProfile = func(path, protocol, server string) {
		u, err := url.Parse(server)
		if err != nil {
			return
		}
		app.Post(func() {
			if s := c.sessions[path]; s != nil {
				s.protocol, s.gateway = protocolName(protocol), u.Host
				c.changes.Set(c.changes.GetUntracked() + 1)
			}
		})
	}
	c.manager.OnResources = func(path string, entries []resourceinfo.Entry) {
		app.Post(func() {
			if s := c.sessions[path]; s != nil && s.state != "正在断开" {
				s.resources = entries
				c.changes.Set(c.changes.GetUntracked() + 1)
			}
		})
	}
	c.manager.OnWebApps = func(path string, apps []client.WebApplication) {
		app.Post(func() {
			if s := c.sessions[path]; s != nil && s.state != "正在断开" {
				s.webApps = apps
				c.changes.Set(c.changes.GetUntracked() + 1)
			}
		})
	}
	c.manager.OnTunnel = func(path string, info client.TunnelInfo) {
		app.Post(func() {
			if s := c.sessions[path]; s != nil && s.state != "正在断开" {
				s.tunnel = info
				if s.state == "已连接" {
					c.changes.Set(c.changes.GetUntracked() + 1)
				}
			}
		})
	}
	c.manager.PasswordUI = c
	c.manager.ChallengeUI = c
	c.manager.CertificateUI = c
	// Desktop connections and probes use the configured sources directly.
	// A nil callback would fall back to the CLI's terminal prompt.
	c.manager.ConfirmSource = func(ctx context.Context, _, _ string) bool { return ctx.Err() == nil }
	c.initProfiles(dir)
	desktop.OnReopen(app, c.showOverview)
	desktop.OnQuitRequest(app, func(q *desktop.QuitRequest) {
		if c.pendingDelete != "" && !q.Forced() {
			q.Cancel()
			return
		}
		if !c.active() {
			return
		}
		c.quitting = true
		done := c.stopAll()
		allow := q.Defer()
		go func() {
			for _, d := range done {
				<-d
			}
			allow(true)
		}()
	})
	app.OnQuit(func(ctx context.Context) {
		for _, d := range c.stopAll() {
			select {
			case <-d:
			case <-ctx.Done():
				return
			}
		}
	})
	macOS := app.Env().OS() == core.OSMacOS
	if macOS {
		c.setMacMenu()
	}
	idle, left, right, connected := trayImages(app.Env().OS())
	trayOptions := desktop.TrayOptions{
		Tooltip: "UnEasyConnect", Width: 24,
		Icon: idle.png, Template: macOS,
		OnClick: c.showOverview,
		Menu: func() []desktop.MenuItem {
			return []desktop.MenuItem{
				{Label: "显示主窗口", OnSelect: c.showOverview},
				{Label: "检查更新", OnSelect: c.checkAndShowUpdate},
				{Label: aboutTitle, OnSelect: c.showAbout},
				{Label: "退出", OnSelect: app.RequestQuit},
			}
		},
	}
	// On Windows the tray surface tracks the taskbar theme independently
	// of the app theme and rasterizes the color brand SVG at the shell's
	// actual icon size, using currentColor for an adaptive outer rim.
	var glyph *core.Signal[*core.SVG]
	if idle.svg != nil {
		glyph = core.NewSignal(app, idle.svg)
		trayOptions.Width = 22
		trayOptions.View = func(cx *core.Scope) core.Node {
			return core.Icon{SVGFunc: glyph.Get, StyleFunc: func() core.Style {
				rim := core.RGBA(0x000000, 0.08)
				if cx.Dark() {
					rim = core.RGBA(0xffffff, 0.22)
				}
				return core.Style{Width: core.Pct(100), Height: core.Pct(100), Color: rim}
			}}
		}
	}
	tray := desktop.NewTray(app, trayOptions)
	show := func(frame trayFrame) {
		if glyph != nil {
			glyph.Set(frame.svg)
		}
		// Keep the PNG fallback in sync if native view rendering is unavailable.
		tray.SetIcon(frame.png, macOS)
	}
	app.Effect(func() {
		switch status := c.status.Get(); {
		case status == "未连接":
			show(idle)
		case strings.HasPrefix(status, "已连接"):
			show(connected)
		default:
			// NSGo cancels timers owned by this effect on status change or quit.
			current, next := left, right
			var blink func()
			blink = func() {
				show(current)
				current, next = next, current
				app.AfterFunc(480*time.Millisecond, blink)
			}
			blink()
		}
	})
	if runtime.GOOS == "linux" {
		// Some desktops have no StatusNotifier host. Keep the settings window reachable.
		app.Effect(func() {
			if tray.Visible() {
				desktop.SetShutdownMode(app, desktop.ShutdownOnExplicit)
			} else {
				desktop.SetShutdownMode(app, desktop.ShutdownOnLastWindowClose)
				app.Untrack(c.open)
			}
		})
	}
	c.open()
	return c
}

func (c *controller) openWindow(opts desktop.WindowOptions, content func(*core.Scope) core.Node) *core.Window {
	return desktop.OpenWindow(c.app, opts, func(cx *core.Scope) core.Node {
		cx.SetTheme(c.theme)
		if cx.Env().OS() == core.OSMacOS {
			cx.OnKeyWith("mod+w", core.KeyOptions{When: core.KeyAlways}, cx.CloseWindow)
			// Keyed windows mount once, even when the tray raises them again.
			c.openWindows++
			if c.openWindows == 1 {
				desktop.SetDockVisible(c.app, true)
			}
			cx.Cleanup(func() {
				c.openWindows--
				if c.openWindows == 0 {
					desktop.SetDockVisible(c.app, false)
				}
			})
		}
		return content(cx)
	})
}

func (c *controller) open() {
	opts := desktop.WindowOptions{
		Key: "settings", Title: "UnEasyConnect", Width: 1020, Height: 680,
		TitleBar: desktop.TitleBarHidden, TitleBarHeight: ui.HeaderHeight,
		Constraints: desktop.WindowConstraints{MinWidth: 940, MinHeight: 550},
	}
	c.openWindow(opts, c.window)
}

func (c *controller) redraw() {
	c.draftSummary.Set(summarizeProfile(c.file))
	c.refresh.Set(c.refresh.GetUntracked() + 1)
}

func (c *controller) locked() bool { c.changes.Get(); return c.sessions[c.path] != nil }

func (c *controller) save() bool {
	if c.locked() || c.path == "" {
		return false
	}
	if c.dirty || c.file.Path != c.path {
		if !c.prepareEditor() {
			return false
		}
		if err := c.file.Save(c.path); err != nil {
			var ruleErr *client.NetworkRuleError
			if errors.As(err, &ruleErr) {
				c.showRules()
			}
			c.setNotice(noticeError, err.Error())
			return false
		}
		c.dirty = false
		c.drafts.spaCodes = nil
		c.editorRevision++
		// Save rebuilds nested profile values. Bind controls to the saved copy.
		c.redraw()
		c.app.Storage().SetItem("profilePath", c.path)
	}
	c.setNotice(noticeSuccess, "配置已保存")
	return true
}

func (c *controller) prepareEditor() bool {
	_, externalHID := c.file.Sources["vpn.easyconnect.hid.id"]
	if ec := c.file.VPN.EasyConnect; ec != nil && ec.HID != nil && strings.TrimSpace(ec.HID.ID) == "" && !externalHID {
		c.tab.Set("VPN 网关")
		c.setNotice(noticeError, "请填写硬件特征码或关闭手动指定")
		return false
	}
	if err := c.applyRules(); err != nil {
		c.showRules()
		c.setNotice(noticeError, err.Error())
		return false
	}
	c.requireVerification()
	seconds := strings.TrimSpace(c.seconds)
	if !c.external("connection.timeout") && seconds != timeoutSeconds(c.file.Connection.Timeout) {
		if seconds == "" {
			c.file.Connection.Timeout = ""
		} else {
			d, err := time.ParseDuration(seconds + "s")
			if err != nil || d <= 0 || strings.Trim(seconds, "0123456789.") != "" {
				c.tab.Set("出站方式")
				c.setNotice(noticeError, "连接超时请填写大于 0 的秒数")
				return false
			}
			c.file.Connection.Timeout = seconds + "s"
		}
	}
	if c.external("connection.transport", "connection.use_proxy", "connection.proxy_url") {
		return true
	}
	raw, err := c.proxy.encode()
	if err != nil {
		c.tab.Set("出站方式")
		c.setNotice(noticeError, err.Error())
		return false
	}
	c.file.Connection.Transport = ""
	if c.proxy.mode == "ssh" {
		c.file.Connection.Transport = "ssh"
	} else {
		c.file.Connection.SSH = client.SSHOptions{}
	}
	c.file.Connection.ProxyURL = raw
	c.file.Connection.UseProxy = raw != ""
	return true
}
