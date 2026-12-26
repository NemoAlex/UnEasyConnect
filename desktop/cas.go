package main

import (
	"context"
	"net/url"

	"github.com/nsgo-dev/nsgo/core"
	"uneasyconnect/internal/easyconnect"
)

// Keep the manual form available even when the browser is missing, blocked
// by local policy or closed before the CAS redirect.
func casChallenge(cx *core.Scope, ctx context.Context, ch easyconnect.Challenge, form core.Node, cancel func(), finish func(string)) core.Node {
	entry, _ := url.Parse(ch.LoginURL)
	label := "CAS 登录"
	if ch.Kind == "oauth2" && ch.Message != "" {
		label = ch.Message
	}
	manual := core.NewSignal(cx, false)
	browserCtx, stop := context.WithCancel(ctx)
	cx.Cleanup(stop)
	fallback := func() {
		stop()
		manual.Set(true)
	}
	go func() {
		callback, err := ch.OpenCAS(browserCtx)
		cx.Post(func() {
			if browserCtx.Err() != nil {
				return
			}
			if err != nil || callback == "" {
				fallback()
				return
			}
			finish(callback)
		})
	}()
	return core.Dynamic(func(*core.Scope) core.Node {
		if manual.Get() {
			return form
		}
		return box("flex-1 bg-background p-5 gap-4 justify-center",
			text("请在独立浏览器窗口中完成 "+label, "text-base font-semibold"),
			text(entry.Host, "text-sm font-semibold"),
			text("请核对登录站点。认证后窗口会自动关闭，客户端将继续连接。", "text-sm"),
			box("flex-row justify-end gap-2", button("取消", false, nil, cancel), button("改用手动回调", false, nil, fallback)))
	})
}
