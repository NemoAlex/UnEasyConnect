package main

import (
	"context"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"uneasyconnect/internal/easyconnect"
)

func TestCASWindow(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("uses in-process controller")
	}
	for _, mode := range []string{"automatic", "manual", "cancel", "unavailable"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			dir := t.TempDir()
			result := make(chan string, 1)
			browser := make(chan struct{})
			closed := make(chan struct{})
			const callback = "https://vpn.example/passport/v1/auth/cas?ticket=example"
			ch := easyconnect.Challenge{Kind: "cas", LoginURL: "https://login.example/", OpenCAS: func(ctx context.Context) (string, error) {
				defer close(closed)
				if mode == "unavailable" {
					return "", context.DeadlineExceeded
				}
				select {
				case <-browser:
					return callback, nil
				case <-ctx.Done():
					return "", ctx.Err()
				}
			}}
			var c *controller
			app := nsgotest.StartApp(t, func(cx *core.Scope) {
				c = start(cx, dir)
				c.sessions["demo"] = &connection{state: "连接中", cancel: cancel}
				go func() { v, _ := c.PromptChallenge(ctx, "demo", ch); result <- v }()
			}, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
			app.WaitUntil(time.Second, func() bool { return c.sessions["demo"].state == "等待验证" })
			win := app.Surface("title:CAS 登录 · demo")
			switch mode {
			case "automatic":
				win.Find("text:login.example")
				close(browser)
			case "cancel":
				win.Press("取消")
			default:
				if mode == "manual" {
					win.Press("改用手动回调")
				}
				app.WaitUntil(time.Second, func() bool { return win.Exists("id:完整回调地址") })
				win.Type("id:完整回调地址", callback)
				win.Press("验证")
			}
			app.WaitUntil(time.Second, func() bool { return len(result) > 0 })
			if v := <-result; mode == "cancel" && v != "" || mode != "cancel" && v != callback {
				t.Fatal("unexpected answer")
			}
			select {
			case <-closed:
			case <-time.After(time.Second):
				t.Fatal("browser was not closed")
			}
		})
	}
}
