package main

import (
	"bytes"
	"context"
	"image"
	"image/png"
	"os"
	"path/filepath"
	"testing"
	"time"
	"uneasyconnect/internal/client"

	"github.com/nsgo-dev/nsgo/base"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/desktop"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"uneasyconnect/internal/easyconnect"
)

func TestSecurePromptFocus(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("in-process window focus")
	}
	for _, kind := range []string{"radius", "sms"} {
		t.Run(kind, func(t *testing.T) {
			var app *core.Scope
			var field, other core.Ref
			focused := 0
			a := nsgotest.StartApp(t, func(cx *core.Scope) { app = cx }, nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
			a.BlurWindow()
			a.Post(func() {
				desktop.OpenWindow(app, desktop.WindowOptions{Title: "prompt", Width: 400, Height: 300}, func(cx *core.Scope) core.Node {
					entry := challengeInput(kind, nil, nil)
					entry.Ref = &field
					entry.OnFocus = func() { focused++ }
					return box("gap-2", promptInput("code", entry), promptInput("other", base.Input{Ref: &other, Masked: true}))
				})
			})
			a.Settle()
			w := a.Surface("title:prompt")
			// NSGo owns the initial focus. Activating the window must not schedule a second focus.
			if !w.Find("id:code").Focused || focused != 1 {
				t.Fatalf("expected one mount-time focus, got %d", focused)
			}
			w.FocusWindow()
			if !w.Find("id:code").Focused || focused != 1 {
				t.Fatalf("unexpected focus count on activation: %d", focused)
			}
			a.Post(other.Focus)
			a.Settle()
			w.BlurWindow()
			w.FocusWindow()
			if !w.Find("id:other").Focused || focused != 1 {
				t.Fatal("reactivation stole focus from the selected field")
			}
			a.Post(other.Blur)
			a.Settle()
			w.BlurWindow()
			w.FocusWindow()
			if w.Find("id:code").Focused || focused != 1 {
				t.Fatal("autofocus retried after blur")
			}
		})
	}
}

func TestInvalidCaptcha(t *testing.T) {
	var c controller
	if _, err := c.PromptChallenge(t.Context(), "demo", easyconnect.Challenge{Kind: "captcha", Image: []byte("not an image")}); err == nil {
		t.Fatal("invalid captcha accepted")
	}
}

func TestChallengeWindow(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("uses in-process controller")
	}
	for _, tc := range []struct{ kind, label, want string }{
		{"cert-password", "P12/PFX 证书密码", " test pass "},
		{"spa", "SPA 安全码", "example-code"}, {"spa", "SPA 安全码", ""},
		{"device-apply", "申请添加可信设备", "office-computer"},
		{"device-apply", "申请添加可信设备", ""},
		{"topsec-kick", "TopSAP 登录冲突", "确认"}, {"topsec-kick", "TopSAP 登录冲突", ""},
		{"cas", "CAS 登录", "https://gateway.example/callback"}, {"oauth2", "HTTPS OAuth2 登录", "https://gateway.example/callback"}, {"captcha", "图形验证码", "Ab12"}, {"captcha", "图形验证码", "refresh"}, {"click-captcha", "点选验证码", "refresh"}, {"sms", "短信验证码", "123456"}, {"totp", "动态口令", "654321"}, {"custom-token", "自定义令牌码", "654321"}, {"bind-totp", "绑定动态口令", "123456"}, {"totp", "动态口令", "/rebind"}, {"radius", "RADIUS 口令", "abc123"}, {"domain", "选择认证域", "2"}, {"secondary", "选择二次认证方式", "2"}, {"device", "解绑可信设备", "2,1"}, {"device", "解绑可信设备", ""}, {"sms", "短信验证码", ""},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			dir := t.TempDir()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var c *controller
			answer := make(chan string, 1)
			app := nsgotest.StartApp(t, func(cx *core.Scope) {
				c = start(cx, dir)
				c.sessions["demo"] = &connection{state: "连接中", cancel: cancel}
				go func() {
					ch := easyconnect.Challenge{CanRebindTOTP: tc.want == "/rebind", Kind: tc.kind, Image: appIcon, Choices: []string{"first", "second"}, Required: 1}
					if tc.kind == "bind-totp" {
						var buf bytes.Buffer
						_ = png.Encode(&buf, image.NewGray(image.Rect(0, 0, 41, 41)))
						ch.Image = buf.Bytes()
					}
					if tc.kind == "radius" {
						ch.Message = "请输入令牌显示的口令"
					}
					if tc.kind == "device" {
						ch.Required = 2
					}
					if tc.kind == "device-apply" {
						ch.Message = "填写申请理由"
					}
					if tc.kind == "topsec-kick" {
						ch.Message = "继续会断开旧会话"
					}
					if tc.kind == "sms" {
						ch.Recipient = "****5678"
					}
					if tc.kind == "radius" {
						ch.CodeExpiresAt = time.Now().Add(60 * time.Second)
					}
					if tc.kind == "cas" || tc.kind == "oauth2" {
						ch.LoginURL = "https://auth.example/entry"
					}
					v, err := c.PromptChallenge(ctx, "demo", ch)
					if err == easyconnect.ErrRefreshCaptcha {
						v = "refresh"
					}
					answer <- v
				}()
			}, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
			app.WaitUntil(time.Second, func() bool { return c.sessions["demo"].state == "等待验证" })
			win := app.Surface("title:" + tc.label + " · demo")
			if tc.kind == "radius" {
				win.Find("text:请输入令牌显示的口令")
			}
			switch tc.kind {
			case "topsec-kick":
				win.Find("text:继续会断开旧会话")
				win.Find("text:取消")
				win.Find("text:结束旧会话并登录")
			case "spa":
				if !win.Find("id:" + tc.label).Input.Masked {
					t.Fatal("unmasked SPA input")
				}
			case "cert-password":
				if !win.Find("id:" + tc.label).Input.Masked {
					t.Fatal("certificate password exposed")
				}
			case "sms", "radius":
				if tc.kind == "radius" {
					win.Find("text:验证码将在 60 秒后过期")
				}
				field := win.Find("id:" + tc.label)
				if !field.Focused || !field.Input.Masked || field.Input.AutoComplete != core.AutoCompleteOneTimeCode {
					t.Fatal("expected a masked field with one-time code AutoFill")
				}
			case "captcha":
				field := win.Find("id:" + tc.label)
				if !field.Focused || field.Input.Masked || field.Input.AutoComplete == core.AutoCompleteOneTimeCode {
					t.Fatal("expected a focused plain CAPTCHA without one-time code AutoFill")
				}
			}
			if tc.kind == "sms" {
				win.Find("text:短信接收号码 ****5678")
				if win.Exists("id:重新发送") {
					t.Fatal("resend must be opt-in for each SMS challenge")
				}
				win.Resize(380, 200)
				label := win.Find(`text:"短信验证码"`).Bounds()
				input := win.Find("id:短信验证码")
				field := input.Bounds()
				action := win.Find(`text:"验证"`).Bounds()
				if input.Input.Placeholder == "" || label.Origin.Y+label.Size.Height >= field.Origin.Y || field.Origin.Y+field.Size.Height >= action.Origin.Y || action.Origin.Y+action.Size.Height > 200 {
					t.Fatal("expected a separate SMS label, input with placeholder and visible actions")
				}
			}
			if tc.want == "refresh" {
				win.Press("换一张")
			} else if tc.want == "/rebind" {
				win.Press("重新绑定")
			} else if tc.want == "" {
				win.Close()
			} else if tc.kind == "topsec-kick" {
				win.Press("结束旧会话并登录")
			} else if tc.kind == "domain" || tc.kind == "secondary" {
				win.Press("id:option-2")
				win.Press("继续登录")
			} else if tc.kind == "device" {
				win.Press("id:option-2")
				win.Press("id:option-1")
				win.Press("确认解绑")
			} else if tc.kind == "device-apply" {
				win.Find("text:填写申请理由")
				win.Type("id:申请理由", tc.want)
				win.Press("提交申请")
			} else {
				if tc.kind == "cas" || tc.kind == "oauth2" {
					win.Find("text:auth.example")
					win.Find("text:复制登录链接")
					win.Find("text:前往浏览器登录")
					win.Type("id:完整回调地址", tc.want)
				} else {
					label := tc.label
					if tc.kind == "bind-totp" {
						label = "6 位动态口令"
					}
					win.Type("id:"+label, tc.want)
				}
				win.Press("验证")
			}
			app.WaitUntil(time.Second, func() bool { return len(answer) > 0 })
			if <-answer != tc.want || (ctx.Err() != nil) != (tc.want == "") {
				t.Fatal("unexpected challenge outcome")
			}
			app.Post(func() { delete(c.sessions, "demo") })
		})
	}
}

func TestATrustTOTPSettings(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("uses in-process editor")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "demo.yaml")
	data := `vpn: {protocol: atrust, server: 'https://vpn.example.com', username: demo, password: secret}
network: {mode: socks, socks_listen: '127.0.0.1:0'}
`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	app := nsgotest.StartApp(t, func(cx *core.Scope) { start(cx, dir) }, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	w := app.Surface("title:UnEasyConnect")
	w.Press("配置")
	w.Type("id:TOTP 密钥", "JBSWY3DPEHPK3PXP")
	w.Type("id:认证域", "test")
	w.Type("id:设备 ID", "00112233445566778899aabbccddeeff")
	w.Press("保存配置")
	w.Find("text:配置已保存")
	f, err := client.OpenProfile(path)
	if err != nil || f.VPN.TOTPSecret != "JBSWY3DPEHPK3PXP" || f.VPN.ATrust == nil || f.VPN.ATrust.AuthDomain != "test" || f.VPN.ATrust.DeviceID != "00112233445566778899aabbccddeeff" {
		t.Fatal("aTrust settings not saved", err)
	}
	w.Press("手机号短信")
	w.Type("id:手机号", "13812345678")
	w.Press("保存配置")
	f, err = client.OpenProfile(path)
	if err != nil || f.VPN.ATrust == nil || f.VPN.ATrust.LoginMethod != "sms" || f.VPN.Username != "13812345678" || f.VPN.Password != "" || f.VPN.ATrust.AuthDomain != "" {
		t.Fatal("invalid phone profile", err)
	}
	if w.Exists("CAS") {
		t.Fatal("browser methods should be hidden for SMS login")
	}
	for _, step := range []struct{ label, method string }{
		{"浏览器登录", "cas"}, {"HTTPS OAuth2", "https_oauth2"},
		{"第三方登录", "dingtalk"}, {"企业微信", "qywechat"},
		{"官方客户端", "one_key"}, {"浏览器交接", "portal"},
	} {
		w.Press(step.label)
		if w.Exists("id:用户名") || w.Exists("id:密码") || w.Exists("id:手机号") || w.Exists("id:自动重连") {
			t.Fatal("unexpected browser login fields")
		}
		w.Press("保存配置")
		f, err = client.OpenProfile(path)
		if err != nil || f.VPN.Username != "" || f.VPN.Password != "" || f.VPN.ATrust.LoginMethod != step.method {
			t.Fatal("browser profile", err)
		}
	}
}

func TestTopsecLoginEditor(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("uses in-process editor")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "demo.yaml")
	data := `vpn: {protocol: topsec, server: 'https://vpn.example.com', username: demo, password: secret, totp_secret: JBSWY3DPEHPK3PXP}
network: {mode: tun}
`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	app := nsgotest.StartApp(t, func(cx *core.Scope) { start(cx, dir) }, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	w := app.Surface("title:UnEasyConnect")
	w.Press("配置")
	w.Press("短信登录")
	if w.Exists("id:密码") || w.Exists("id:TOTP 密钥") || w.Exists("id:自动重连") {
		t.Fatal("password controls in SMS")
	}
	w.Type("id:用户名或手机号", "13800000000")
	w.Press("保存配置")
	f, err := client.OpenProfile(path)
	if err != nil || f.VPN.Topsec.LoginMethod != "sms" || f.VPN.Username != "13800000000" || f.VPN.Password != "" || f.VPN.TOTPSecret != "" {
		t.Fatal("bad SMS profile", err)
	}
	w.Press("高级设置")
	w.Press("证书")
	w.Find("text:客户端证书")
	if w.Enabled("id:忽略 VPN 服务器证书错误") || w.Exists("id:密码") {
		t.Fatal("insecure certificate login")
	}
	w.Press("证书加密码")
	w.Type("id:密码", "different")
	for _, step := range []struct{ label, method string }{{"扫码", "qrcode"}, {"企业微信", "qywechat"}, {"钉钉", "dingtalk"}, {"浏览器", "oauth2"}} {
		w.Press(step.label)
		if w.Exists("id:用户名") || w.Exists("id:密码") || w.Exists("id:TOTP 密钥") || w.Exists("id:自动重连") {
			t.Fatal("unexpected credential controls")
		}
		w.Press("保存配置")
		f, err = client.OpenProfile(path)
		if err != nil || f.VPN.Username != "" || f.VPN.Password != "" || f.VPN.Topsec.LoginMethod != step.method || f.VPN.TOTPSecret != "" {
			t.Fatal(step.method, err)
		}
	}
	w.Press("账号")
	w.Press("保存配置")
	f, err = client.OpenProfile(path)
	if err != nil || f.VPN.Username != "demo" || f.VPN.Password != "secret" || f.VPN.TOTPSecret == "" {
		t.Fatal("lost draft", err)
	}
}

func TestTopsecApprovalWindow(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("uses in-process controller")
	}
	for _, kind := range []string{"qrcode", "topsec-sso", "oauth2"} {
		t.Run(kind, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			result := make(chan string, 1)
			done := make(chan struct{})
			var c *controller
			ch := easyconnect.Challenge{Kind: kind, WaitForQR: func(func()) error {
				select {
				case <-done:
					return nil
				case <-ctx.Done():
					return ctx.Err()
				}
			}}
			title, want := "TopSAP 单点登录", "确认"
			switch kind {
			case "qrcode":
				title = "扫码登录"
				var buf bytes.Buffer
				_ = png.Encode(&buf, image.NewGray(image.Rect(0, 0, 41, 41)))
				ch.Image, ch.Message = buf.Bytes(), "手机 TopSAP 扫码登录"
			case "topsec-sso":
				ch.LoginURL = "https://vpn.example/login"
			case "oauth2":
				title, want = "企业微信扫码登录", "https://vpn.example/vone/login/oauth2?code=demo"
				ch.Message, ch.LoginURL = title, "https://vpn.example/login"
				ch.OpenCAS = func(context.Context) (string, error) { <-done; return want, nil }
			}
			dir := t.TempDir()
			app := nsgotest.StartApp(t, func(cx *core.Scope) {
				c = start(cx, dir)
				c.sessions["demo"] = &connection{state: "连接中", cancel: cancel}
				go func() { v, _ := c.PromptChallenge(ctx, "demo", ch); result <- v }()
			}, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
			app.WaitUntil(time.Second, func() bool { return c.sessions["demo"].state == "等待验证" })
			win := app.Surface("title:" + title + " · demo")
			if kind == "topsec-sso" {
				win.Find("text:前往浏览器登录")
				win.Find("text:复制登录链接")
			}
			if kind == "oauth2" {
				win.Find("text:改用手动回调")
			}
			win.Find("text:取消")
			close(done)
			app.WaitUntil(time.Second, func() bool { return len(result) != 0 })
			if <-result != want {
				t.Fatal("missing approval")
			}
			app.Post(func() { delete(c.sessions, "demo") })
		})
	}
}
