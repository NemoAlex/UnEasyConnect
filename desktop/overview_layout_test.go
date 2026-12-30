package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"github.com/nsgo-dev/nsgo/ui"
	"uneasyconnect/internal/client"
)

func TestWindowHeaderByPlatform(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("simulated desktop caption buttons")
	}
	for _, platform := range []core.OS{core.OSWindows, core.OSMacOS, core.OSLinux} {
		t.Run(string(platform), func(t *testing.T) {
			dir := t.TempDir()
			app := nsgotest.StartApp(t, func(cx *core.Scope) { start(cx, dir) },
				nsgotest.Storage(map[string]string{}),
				nsgotest.Environment(core.Environment{OS: platform, Idiom: core.IdiomDesktop}))
			caption := core.Edges{Top: ui.HeaderHeight, Right: 112}
			if platform == core.OSMacOS {
				caption.Left, caption.Right = 80, 0
			}
			app.SetWindowEnvironment(appName, func(e *core.Environment) { e.TitleBar = caption })
			w := app.Surface("title:" + appName)
			if platform != core.OSWindows {
				if w.Exists("id:应用图标") || w.Exists("id:sidebar-header >> text:"+appName) || w.Exists("id:窗口按钮分隔线") {
					t.Fatal("unexpected Windows header")
				}
				w.Find("id:sidebar-footer >> text:" + appName + " " + currentVersion())
				if top := w.Find("id:content-header").Bounds().Origin.Y; top != 5 {
					t.Fatalf("lost the original header inset: %v", top)
				}
				return
			}

			w.Find("id:sidebar-footer >> " + currentVersion())
			for _, selector := range []string{"id:sidebar-header >> id:应用图标", "id:sidebar-header >> text:" + appName,
				"id:content-header >> text:连接概览", "id:content-header >> text:全部日志", "id:窗口按钮分隔线"} {
				b := w.Find(selector).Bounds()
				if center := b.Origin.Y + b.Size.Height/2; center != caption.Top/2 {
					t.Errorf("%s center = %v, want caption center %v", selector, center, caption.Top/2)
				}
			}
			app.SetWindowEnvironment(appName, func(e *core.Environment) { e.TitleBar = core.Edges{} })
			if w.Exists("id:窗口按钮分隔线") {
				t.Fatal("caption divider visible without window controls")
			}
		})
	}
}

func TestWindowsConnectionLayout(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("simulated Windows title bar and window geometry")
	}
	dir := t.TempDir()
	name := strings.Repeat("杭州总部办公VPN测试", 3)
	path := filepath.Join(dir, name+".yaml")
	tunPath := filepath.Join(dir, "tunnel.yaml")
	const vpn = "vpn: {protocol: easyconnect, server: 'https://vpn.example.com', username: demo, password: demo}\n"
	for file, network := range map[string]string{
		path:    "network: {mode: socks, socks_listen: '127.0.0.1:0'}\n",
		tunPath: "network: {mode: tun}\n",
	} {
		if err := os.WriteFile(file, []byte(vpn+network), 0600); err != nil {
			t.Fatal(err)
		}
	}
	const addr = "127.0.0.1:51234"
	tunnel := client.TunnelInfo{
		Interface: "UnEasyConnect-12345-1",
		IP:        netip.MustParseAddr("192.168.123.123"),
		DNS:       []netip.Addr{netip.MustParseAddr("192.168.112.123"), netip.MustParseAddr("192.168.112.124")},
	}
	app := nsgotest.StartApp(t, func(cx *core.Scope) {
		c := start(cx, dir)
		done := make(chan struct{})
		close(done)
		c.sessions[path] = &connection{state: "已连接", listen: addr, cancel: func() {}, done: done}
		c.sessions[tunPath] = &connection{state: "已连接", tunnel: tunnel, connectedAt: cx.Now().Add(-time.Hour), cancel: func() {}, done: done}
		c.updateStatus()
	}, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSWindows, Idiom: core.IdiomDesktop}))
	app.SetWindowEnvironment("UnEasyConnect", func(e *core.Environment) {
		e.TitleBar = core.Edges{Top: 48, Right: 112}
	})
	w := app.Surface("title:UnEasyConnect")
	right := func(b core.Bounds) core.Points { return b.Origin.X + b.Size.Width }
	for _, width := range []core.Points{1020, 940} {
		w.Resize(width, 550)
		nic := w.Find(`text:"` + tunnel.Interface + `"`).Bounds()
		ip := w.Find("text:" + tunnel.IP.String()).Bounds()
		first := w.Find("text:" + tunnel.DNS[0].String()).Bounds()
		second := w.Find("text:" + tunnel.DNS[1].String()).Bounds()
		clock := w.Find("text:在线时长").Bounds()
		if right(nic) > ip.Origin.X || right(ip) > first.Origin.X || right(first) > clock.Origin.X || right(second) > clock.Origin.X {
			t.Fatalf("overlapping tunnel details at width %v: %v %v %v %v %v", width, nic, ip, first, second, clock)
		}
		if width == 940 && second.Origin.Y < first.Origin.Y+first.Size.Height {
			t.Fatalf("expected DNS servers to wrap in the narrow window: %v %v", first, second)
		}
	}
	w.Press("id:sidebar-panel >> " + name)
	for _, width := range []core.Points{940, 1020, 1200} {
		w.Resize(width, 550)
		title := w.Find("id:content-header >> text:" + name).Bounds()
		status := w.Find("id:content-header >> text:已连接").Parent.Bounds()
		copyButton := w.Find("id:content-header >> text:" + addr + " · 复制").Bounds()
		if title.Size.Width < 60 || right(title) > status.Origin.X || right(status) > copyButton.Origin.X {
			t.Fatalf("clipped title or status at width %v: %v %v %v", width, title, status, copyButton)
		}
		disconnect := w.Find("id:content-header >> text:断开连接").Parent.Bounds()
		divider := w.Find("id:窗口按钮分隔线").Bounds()
		if right(disconnect) >= divider.Origin.X || right(divider) >= width-112 || disconnect.Origin.Y+disconnect.Size.Height/2 != ui.HeaderHeight/2 {
			t.Fatalf("misaligned editor actions at width %v: %v %v", width, disconnect, divider)
		}
	}
	w.Find("id:content-header >> text:EasyConnect · SOCKS5独立端口")
}

func TestOverviewActiveCardAlignment(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("in-process layout check")
	}
	app, c := startOverview(t)
	connectedPath := filepath.Join(c.dir, "总部办公.yaml")
	connectingPath := filepath.Join(c.dir, "远程接入.yaml")
	app.Post(func() {
		done := make(chan struct{})
		close(done)
		c.sessions[connectedPath] = &connection{
			state: "已连接", protocol: "EasyConnect", gateway: "oa.example",
			listen: "127.0.0.1:1081", connectedAt: c.app.Now(), cancel: func() {}, done: done,
		}
		c.sessions[connectingPath] = &connection{
			state: "连接中", protocol: "aTrust", gateway: "vpn.example",
			cancel: func() {}, done: done,
		}
		c.updateStatus()
	})
	w := app.Surface("title:UnEasyConnect")
	w.Resize(940, 640)
	w.WaitFor("id:content >> text:已连接", time.Second)
	w.WaitFor("id:content >> text:连接中", time.Second)

	connectedTitle := w.Find("id:content >> text:总部办公")
	connectingTitle := w.Find("id:content >> text:远程接入")
	idleTitle := w.Find("id:content >> text:研发环境")

	connectedRow := connectedTitle.Parent
	connectingRow := connectingTitle.Parent
	idleRow := idleTitle.Parent.Parent.Parent // title -> titleRow -> identity -> idleProfileRow
	if len(connectedRow.Children) < 3 || len(connectingRow.Children) < 3 || len(idleRow.Children) < 2 {
		t.Fatalf("unexpected overview row structure: connected=%d connecting=%d idle=%d",
			len(connectedRow.Children), len(connectingRow.Children), len(idleRow.Children))
	}

	connectedTile := connectedRow.Children[0].Bounds()
	connectingTile := connectingRow.Children[0].Bounds()
	idleTile := idleRow.Children[0].Bounds()
	if connectedTile.Origin.X != idleTile.Origin.X || connectingTile.Origin.X != idleTile.Origin.X {
		t.Fatalf("active and idle icon tiles misaligned: connected=%v connecting=%v idle=%v",
			connectedTile, connectingTile, idleTile)
	}
	if connectedTile.Size.Width != 28 || connectedTile.Size.Height != 28 {
		t.Fatalf("unexpected active icon tile size: %v", connectedTile.Size)
	}

	right := func(b core.Bounds) core.Points { return b.Origin.X + b.Size.Width }
	badge := w.Find("id:content >> text:已连接").Parent.Bounds()
	disconnect := connectedRow.Children[len(connectedRow.Children)-1].Bounds()
	if right(connectedTile) > connectedTitle.Bounds().Origin.X ||
		right(connectedTitle.Bounds()) > badge.Origin.X ||
		right(badge) > disconnect.Origin.X {
		t.Fatalf("overlapping active header elements: tile=%v title=%v badge=%v disconnect=%v",
			connectedTile, connectedTitle.Bounds(), badge, disconnect)
	}

	// Connecting cards keep an amber border throughout, while freshly connected cards
	// briefly highlight green and then settle back to the neutral border.
	connectedCard := connectedRow.Parent
	connectingCard := connectingRow.Parent
	idleCard := idleRow.Parent
	neutralBorder := idleCard.Style.BorderColor
	if connectingCard.Style.BorderColor == neutralBorder {
		t.Fatalf("connecting card should keep an amber border, got neutral %#x", neutralBorder)
	}
	if connectedCard.Style.BorderColor == neutralBorder || connectedCard.Style.BorderColor == connectingCard.Style.BorderColor {
		t.Fatalf("freshly connected card border = %#x, want distinct green highlight (neutral=%#x connecting=%#x)",
			connectedCard.Style.BorderColor, neutralBorder, connectingCard.Style.BorderColor)
	}
	app.Clock.Advance(connectedHighlightHold + 100*time.Millisecond)
	app.Advance(50 * time.Millisecond)
	connectedCard = w.Find("id:content >> text:总部办公").Parent.Parent
	connectingCard = w.Find("id:content >> text:远程接入").Parent.Parent
	if connectedCard.Style.BorderColor != neutralBorder {
		t.Fatalf("connected card border after highlight = %#x, want neutral %#x", connectedCard.Style.BorderColor, neutralBorder)
	}
	if connectingCard.Style.BorderColor == neutralBorder {
		t.Fatalf("connecting card border should remain amber after hold, got neutral %#x", neutralBorder)
	}
}
