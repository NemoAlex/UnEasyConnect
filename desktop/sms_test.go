package main

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"uneasyconnect/internal/easyconnect"
)

func TestSMSChallenge(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("uses in-process controller")
	}
	for _, scenario := range []string{"cooldown", "unsupported", "cancel", "expired"} {
		t.Run(scenario, func(t *testing.T) {
			dir := t.TempDir()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var calls atomic.Int32
			release := make(chan struct{})
			expired := errors.New("认证会话已过期")
			ch := easyconnect.Challenge{
				Kind: "sms", Recipient: "****5678",
				SMSStatus: easyconnect.SMSResendStatus{Message: "可输入此前收到的有效验证码", RetryAt: time.Now().Add(5 * time.Second)},
				ResendSMS: func() (easyconnect.SMSResendStatus, error) {
					calls.Add(1)
					select {
					case <-ctx.Done():
						return easyconnect.SMSResendStatus{}, ctx.Err()
					case <-release:
					}
					switch scenario {
					case "expired":
						return easyconnect.SMSResendStatus{}, expired
					case "unsupported":
						return easyconnect.SMSResendStatus{Message: "VPN 服务器不支持重新发送", Disabled: true}, nil
					default:
						return easyconnect.SMSResendStatus{Message: "已请求发送，请留意手机短信", RetryAt: time.Now().Add(time.Minute)}, nil
					}
				},
			}
			type result struct {
				code string
				err  error
			}
			done := make(chan result, 1)
			var c *controller
			app := nsgotest.StartApp(t, func(cx *core.Scope) {
				c = start(cx, dir)
				c.sessions["demo"] = &connection{state: "连接中", cancel: cancel}
				go func() {
					code, err := c.PromptChallenge(ctx, "demo", ch)
					done <- result{code, err}
				}()
			}, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
			app.WaitUntil(time.Second, func() bool { return c.sessions["demo"].state == "等待验证" })
			win := app.Surface("title:短信验证码 · demo")
			win.Resize(380, 252)
			win.Find("text:短信接收号码 ****5678")
			win.Find("text:可输入此前收到的有效验证码")
			entry := win.Find("id:短信验证码")
			if !entry.Input.Masked || entry.Input.AutoComplete != core.AutoCompleteOneTimeCode {
				t.Fatal("expected a masked SMS field with one-time code AutoFill")
			}
			field, resend, verify := entry.Bounds(), win.Find("id:重新发送").Bounds(), win.Find(`text:"验证"`).Bounds()
			if field.Size.Width < 120 || field.Origin.X+field.Size.Width >= resend.Origin.X || resend.Origin.X+resend.Size.Width > 380 || verify.Origin.Y+verify.Size.Height > 252 {
				t.Fatal("expected a masked SMS field, adjacent resend button and visible actions")
			}
			win.Type("id:短信验证码", "001234")
			if win.Enabled("id:重新发送") || !win.Enabled(`text:"验证"`) {
				t.Fatal("initial cooldown should only disable resend")
			}
			app.Advance(6 * time.Second)
			if !win.Enabled("id:重新发送") || calls.Load() != 0 {
				t.Fatal("countdown must enable resend without requesting a code")
			}
			win.Focus("id:重新发送")
			win.Press("id:重新发送")
			app.WaitUntil(time.Second, func() bool { return calls.Load() == 1 })
			if !win.Find("id:短信验证码").Focused {
				t.Fatal("resend should return focus to the SMS field")
			}
			win.Find("text:正在请求 VPN 服务器发送短信")
			if win.Enabled("id:重新发送") || win.Enabled(`text:"验证"`) || !win.Enabled("取消") {
				t.Fatal("only cancellation should be available while sending")
			}
			win.Submit("id:短信验证码")
			var want result
			switch scenario {
			case "cancel":
				win.Press("取消")
				want.err = context.Canceled
			case "expired":
				close(release)
				want.err = expired
			default:
				close(release)
				if scenario == "unsupported" {
					win.WaitFor("text:VPN 服务器不支持重新发送", time.Second)
					app.Advance(2 * time.Second)
				} else {
					win.WaitFor("text:已请求发送", time.Second)
					win.Find("text:重新发送 (")
				}
				if win.Enabled("id:重新发送") || !win.Enabled(`text:"验证"`) {
					t.Fatal("should still accept the entered code")
				}
				if win.Find("id:短信验证码").Input.AutoComplete != core.AutoCompleteOneTimeCode {
					t.Fatal("resend should preserve one-time code AutoFill")
				}
				win.Press("验证")
				want.code = "001234"
			}
			app.WaitUntil(time.Second, func() bool { return len(done) > 0 })
			if got := <-done; got != want || calls.Load() != 1 {
				t.Fatal("unexpected SMS result or request count")
			}
			app.Post(func() { delete(c.sessions, "demo") })
		})
	}
}
