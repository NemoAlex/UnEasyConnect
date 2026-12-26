package main

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/ui"
	"uneasyconnect/internal/easyconnect"
)

// The timer only updates the label. The protocol enforces the deadline.
func startCountdown(cx *core.Scope, expires time.Time, update func(int64)) {
	deadline := cx.Now().Add(time.Until(expires))
	var tick func()
	tick = func() {
		left := deadline.Sub(cx.Now())
		if left <= 0 {
			update(0)
			return
		}
		update(1 + int64((left-1)/time.Second))
		cx.AfterFunc(min(time.Second, left), tick)
	}
	tick()
}

func codeCountdown(cx *core.Scope, expires time.Time) core.Node {
	hint := core.NewSignal(cx, "")
	startCountdown(cx, expires, func(seconds int64) {
		if seconds == 0 {
			hint.Set("验证码已过期")
		} else {
			hint.Set(fmt.Sprintf("验证码将在 %d 秒后过期", seconds))
		}
	})
	return core.Text{Class: "text-sm text-text-muted", ContentFunc: hint.Get}
}

func smsChallenge(cx *core.Scope, ctx context.Context, ch easyconnect.Challenge, cancel func(), finish func(string, error)) core.Node {
	code := core.NewSignal(cx, "")
	codeField := &core.Ref{}
	sending := core.NewSignal(cx, false)
	status := core.NewSignal(cx, ch.SMSStatus)
	seconds := core.NewSignal(cx, int64(0))

	countdown := func(s easyconnect.SMSResendStatus) {
		if !s.Disabled && !s.RetryAt.IsZero() {
			startCountdown(cx, s.RetryAt, seconds.Set)
		}
	}
	countdown(ch.SMSStatus)
	disabled := func() bool { return sending.Get() || status.Get().Disabled || seconds.Get() > 0 }
	resend := ui.Button{
		TestID: "重新发送", Variant: ui.ButtonSecondary, Disabled: disabled,
		Style: core.Style{MinWidth: core.Pt(128)},
		Busy:  sending.Get, BusyLabel: "发送中…",
		TextFunc: func() string {
			label := "重新发送"
			if status.Get().RequiresSend {
				label = "发送验证码"
			}
			if n := seconds.Get(); n > 0 {
				return fmt.Sprintf("%s (%ds)", label, n)
			}
			return label
		},
		OnPress: func() {
			if ctx.Err() != nil || disabled() {
				return
			}
			sending.Set(true)
			codeField.Focus()
			go func() {
				next, err := ch.ResendSMS()
				cx.Post(func() {
					if ctx.Err() != nil {
						return
					}
					if err != nil {
						finish("", err)
						return
					}
					status.Set(next)
					countdown(next)
					sending.Set(false)
				})
			}()
		},
	}
	submit := func(value string) {
		if v := strings.TrimSpace(value); v != "" && !sending.GetUntracked() && !status.GetUntracked().RequiresSend && ctx.Err() == nil {
			finish(v, nil)
		}
	}
	entry := challengeInput(ch.Kind, code.Set, submit)
	entry.Ref = codeField
	input := promptInput("短信验证码", entry)
	hint := core.Text{Class: "text-sm text-text-muted", Style: core.Style{MinHeight: core.Pt(36)}, ContentFunc: func() string {
		if sending.Get() {
			return "正在请求网关发送短信…"
		}
		if s := status.Get(); s.Message != "" {
			return s.Message
		}
		return "未收到短信时，可重新发送。"
	}}
	verify := button("验证", true, func() bool { return sending.Get() || status.Get().RequiresSend || strings.TrimSpace(code.Get()) == "" }, func() { submit(code.GetUntracked()) })
	return box("flex-1 bg-background p-5 gap-3 justify-center",
		text("短信接收号码 "+ch.Recipient, "text-sm"),
		box("flex-row items-end gap-2", box("flex-1 min-w-0", input), resend),
		hint,
		box("flex-row justify-end gap-2", button("取消", false, nil, cancel), verify))
}
