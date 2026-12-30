package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"uneasyconnect/internal/browserlogin"
	"uneasyconnect/internal/easyconnect"
)

func TestWeComRequiresHTTPS(t *testing.T) {
	var c controller
	for _, address := range []string{"", "http://127.0.0.1/entry", "https://user@auth.example/entry"} {
		ch := easyconnect.Challenge{Kind: "oauth2", Scan: &browserlogin.Scan{Name: "企业微信"}, LoginURL: address}
		if _, err := c.PromptChallenge(t.Context(), "demo", ch); err == nil || err.Error() != "无效的登录地址" {
			t.Fatal("expected an invalid login address error")
		}
	}
}

func TestWeComChallengeWindow(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("uses in-process controller")
	}
	const callback = "https://gw.example/passport/v1/auth/qywechat?state=private-state&code=private-code"
	for _, scenario := range []string{"automatic", "manual", "timeout", "dismiss", "cancel", "direct"} {
		t.Run(scenario, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			dir := t.TempDir()
			ch := easyconnect.Challenge{Kind: "oauth2", Scan: &browserlogin.Scan{Name: "企业微信"}, LoginURL: "https://auth.example/entry?state=private-state"}
			callbacks := make(chan browserlogin.Result, 1)
			page := &browserlogin.Page{URL: "http://127.0.0.1:12345/private-page", Callback: callbacks}
			type outcome struct {
				answer string
				err    error
			}
			result := make(chan outcome, 1)
			var c *controller
			app := nsgotest.StartApp(t, func(cx *core.Scope) {
				c = start(cx, dir)
				c.sessions["demo"] = &connection{state: "连接中", cancel: cancel}
				go func() {
					var r outcome
					if scenario == "direct" {
						r.answer, r.err = c.PromptChallenge(ctx, "demo", ch)
					} else {
						r.answer, r.err = c.promptChallenge(ctx, "demo", ch, page)
					}
					result <- r
				}()
			}, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
			app.WaitUntil(time.Second, func() bool { return c.sessions["demo"].state == "等待验证" })
			win := app.Surface("title:企业微信登录 · demo")
			if scenario == "automatic" || scenario == "direct" {
				first := "请用企业微信扫码，在手机上确认后将自动继续登录。"
				if scenario == "direct" {
					first = "核对登录站点后，在浏览器中用企业微信登录，再粘贴本次登录的完整 VPN 服务器 HTTPS 回调地址。请勿分享登录链接或回调地址。"
				}
				for _, size := range [][2]core.Points{{520, 390}, {380, 300}} {
					win.Resize(size[0], size[1])
					hint := win.Find("text:" + first).Bounds()
					input := win.Find("id:完整回调地址").Bounds()
					button := win.Find("text:验证").Bounds()
					if hint.Origin.Y < 0 || input.Origin.Y+input.Size.Height >= button.Origin.Y || button.Origin.Y+button.Size.Height > size[1] {
						t.Fatal("WeCom login controls clipped or overlapping")
					}
				}
			}
			if scenario == "direct" {
				win.Find("text:auth.example")
				win.Press("前往浏览器登录")
				if len(app.OpenedURLs) != 1 || app.OpenedURLs[0] != ch.LoginURL {
					t.Fatal("expected the original HTTPS login page")
				}
			} else {
				win.Press("打开扫码页面")
				if len(app.OpenedURLs) != 1 || app.OpenedURLs[0] != page.URL {
					t.Fatal("expected the local QR page")
				}
			}
			switch scenario {
			case "automatic":
				callbacks <- browserlogin.Result{Callback: callback}
			case "manual", "direct":
				win.Type("id:完整回调地址", callback)
				win.Press("验证")
				close(callbacks)
			case "timeout":
				close(callbacks)
			case "dismiss":
				win.Close()
				callbacks <- browserlogin.Result{Callback: callback}
			case "cancel":
				cancel()
				close(callbacks)
			}
			app.WaitUntil(time.Second, func() bool { return len(result) > 0 && c.sessions["demo"].state != "等待验证" })
			r := <-result
			switch scenario {
			case "timeout":
				if r.err == nil || !strings.Contains(r.err.Error(), "超时，请重新登录") || r.answer != "" || ctx.Err() != nil {
					t.Fatal("missing retry guidance after timeout")
				}
			case "dismiss", "cancel":
				if !errors.Is(r.err, context.Canceled) || r.answer != "" {
					t.Fatal("cancellation was lost")
				}
			default:
				if r.answer != callback || r.err != nil || ctx.Err() != nil {
					t.Fatal("did not deliver the complete callback")
				}
			}
			if strings.Contains(c.history["demo"], "private-") {
				t.Fatal("session log contains login data")
			}
			app.Post(func() { delete(c.sessions, "demo") })
		})
	}
}
