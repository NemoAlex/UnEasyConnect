package main

import (
	"bytes"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
)

func TestTrayAnimation(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("uses the simulated clock")
	}
	for _, platform := range []core.OS{core.OSMacOS, core.OSWindows, core.OSLinux} {
		t.Run(string(platform), func(t *testing.T) {
			dir := t.TempDir()
			var c *controller
			app := nsgotest.StartApp(t, func(cx *core.Scope) { c = start(cx, dir) },
				nsgotest.Environment(core.Environment{OS: platform, Idiom: core.IdiomDesktop}))
			template := platform == core.OSMacOS
			idle, left, right, connected := trayImages(platform)
			check := func(ms int, want trayFrame) {
				t.Helper()
				app.Advance(time.Duration(ms) * time.Millisecond)
				got := app.Tray("index:0")
				if got.Template != template || got.HasView != (platform == core.OSWindows) || !bytes.Equal(got.Icon, want.png) {
					t.Fatalf("unexpected tray frame after %d ms", ms)
				}
			}
			busy := func() { c.status.Set("1 个会话处理中") }
			check(0, idle)
			app.Post(busy)
			check(0, left)
			check(479, left)
			check(1, right)
			check(480, left)
			app.Post(func() { c.status.Set("已连接 1 个 VPN") })
			check(0, connected)
			check(960, connected)
			app.Post(busy)
			check(0, left)
			check(480, right)
			app.Post(func() { c.status.Set("未连接") })
			check(0, idle)
			check(960, idle)
		})
	}
}

func TestWindowsTrayGlyphs(t *testing.T) {
	idle, left, right, connected := trayImages(core.OSWindows)
	lightRim := core.RGBA(0x000000, 0.08)
	darkRim := core.RGBA(0xffffff, 0.22)
	for _, size := range []int{16, 20, 24, 32} {
		for _, rim := range []core.Color{lightRim, darkRim} {
			seen := map[string]bool{}
			for _, frame := range []trayFrame{idle, left, right, connected} {
				img, err := core.RasterizeSVG(frame.svg, size, size, rim)
				if err != nil {
					t.Fatal(err)
				}
				if img.RGBAAt(0, 0).A != 0 || seen[string(img.Pix)] {
					t.Fatalf("opaque corner or indistinguishable frames at %d px", size)
				}
				seen[string(img.Pix)] = true
			}
		}
		// Connected icon should render brand colors (non-grayscale) and adapt its outer rim to taskbar theme.
		lightConn, err := core.RasterizeSVG(connected.svg, size, size, lightRim)
		if err != nil {
			t.Fatal(err)
		}
		darkConn, err := core.RasterizeSVG(connected.svg, size, size, darkRim)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(lightConn.Pix, darkConn.Pix) {
			t.Fatalf("light and dark taskbar rims produced identical pixels at %d px", size)
		}
		colored := false
		for y := 0; y < size && !colored; y++ {
			for x := 0; x < size; x++ {
				p := lightConn.RGBAAt(x, y)
				if p.A > 0 && (p.R != p.G || p.G != p.B) {
					colored = true
					break
				}
			}
		}
		if !colored {
			t.Fatalf("connected tray icon at %d px has no color pixels", size)
		}
	}
}
