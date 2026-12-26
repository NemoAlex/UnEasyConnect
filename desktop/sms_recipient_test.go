package main

import (
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"testing"
	"time"
	"uneasyconnect/internal/easyconnect"
)

func TestSMSRecipientDialogs(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("uses in-process controller")
	}
	for _, kind := range []string{"sms-phone", "bind-phone", "sms"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			done := make(chan string, 1)
			ch := easyconnect.Challenge{Kind: kind}
			label, want := "选择短信接收号码", "2"
			switch kind {
			case "sms-phone":
				ch.Choices = []string{"****1111", "****2222"}
				ch.Required = 1
			case "bind-phone":
				label, want = "首次绑定手机号", "13800002222"
			case "sms":
				label, want = "短信验证码", "123456"
				ch.Recipient = "****2222"
				ch.SMSStatus.RequiresSend = true
				ch.ResendSMS = func() (easyconnect.SMSResendStatus, error) {
					return easyconnect.SMSResendStatus{Message: "已发送"}, nil
				}
			}
			var c *controller
			app := nsgotest.StartApp(t, func(cx *core.Scope) {
				c = start(cx, dir)
				c.sessions["demo"] = &connection{state: "连接中", cancel: func() {}}
				go func() {
					v, err := c.PromptChallenge(t.Context(), "demo", ch)
					if err != nil {
						t.Error(err)
					}
					done <- v
				}()
			}, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
			app.WaitUntil(time.Second, func() bool { return c.sessions["demo"].state == "等待验证" })
			w := app.Surface("title:" + label + " · demo")
			switch kind {
			case "sms-phone":
				w.Press("id:option-2")
				w.Press("下一步")
			case "bind-phone":
				if !w.Find("id:手机号码").Input.Masked {
					t.Fatal("phone visible")
				}
				w.Type("id:手机号码", want)
				w.Press("下一步")
			case "sms":
				w.Press("发送验证码")
				w.WaitFor("text:已发送", time.Second)
				w.Type("id:短信验证码", want)
				w.Press("验证")
			}
			select {
			case got := <-done:
				if got != want {
					t.Fatal("unexpected answer")
				}
			case <-time.After(time.Second):
				t.Fatal("dialog stuck")
			}
		})
	}
}
