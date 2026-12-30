package main

import (
	"context"
	"errors"
	"net/url"
	"strings"

	"github.com/nsgo-dev/nsgo/base"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"

	"uneasyconnect/internal/atrust"
	"uneasyconnect/internal/browserlogin"
	"uneasyconnect/internal/protocol"
)

type finishChallenge func(string, error)

func (f challengeForm) render(cx *core.Scope, ctx context.Context, cancel func(), finish finishChallenge) core.Node {
	ch := f.ch
	accept := func(value string) { finish(value, nil) }
	refresh := func() { finish("", protocol.ErrRefreshCaptcha) }
	var switchMode func()
	if ch.CanSwitchCaptcha {
		switchMode = func() { finish("", protocol.ErrSwitchCaptcha) }
	}
	switch {
	case f.selection:
		return selectionForm(cx, ch, cancel, accept)
	case ch.Kind == "topsec-kick":
		confirm := ui.Button{Text: "结束旧会话并登录", Variant: ui.ButtonDanger, OnPress: func() { accept("确认") }}
		return box("flex-1 bg-background p-5 gap-4 justify-center", text(ch.Message, "text-sm"),
			box("flex-row justify-end gap-2", button("取消", false, nil, cancel), confirm))
	case ch.Kind == "click-captcha":
		return clickCaptcha(cx, ch.Image, f.image, cancel, refresh, switchMode, accept)
	case ch.Kind == "sms" && ch.ResendSMS != nil:
		return smsChallenge(cx, ctx, ch, cancel, finish)
	case ch.Kind == "device-apply":
		return deviceApplicationForm(cx, ch, cancel, accept)
	case ch.Kind == "qrcode" || ch.Kind == "topsec-sso":
		return qrLoginForm(cx, ctx, ch, cancel, finish)
	default:
		return f.textForm(cx, ctx, cancel, refresh, switchMode, finish)
	}
}

func deviceApplicationForm(cx *core.Scope, ch protocol.Challenge, cancel func(), submit func(string)) core.Node {
	input := core.NewSignal(cx, "")
	return box("flex-1 bg-background p-5 gap-4 justify-center",
		text(ch.Message, "text-sm"),
		promptInput("申请理由", base.Input{AutoFocus: true, OnChange: input.Set}),
		box("flex-row justify-end gap-2", button("取消", false, nil, cancel),
			button("提交申请", true, func() bool { return !atrust.ValidDeviceReason(input.Get()) }, func() {
				if v := strings.TrimSpace(input.GetUntracked()); atrust.ValidDeviceReason(v) {
					submit(v)
				}
			})))
}

func qrLoginForm(cx *core.Scope, ctx context.Context, ch protocol.Challenge, cancel func(), finish finishChallenge) core.Node {
	message := "请用手机扫码并确认登录，确认后将自动继续。"
	if ch.Message != "" {
		message = "请用手机 TopSAP 扫码并确认登录。"
	}
	hint := core.NewSignal(cx, message)
	go func() {
		err := ch.WaitForQR(func() {
			cx.Post(func() { hint.Set("扫码成功，请在手机上确认登录。") })
		})
		cx.Post(func() {
			if ctx.Err() != nil {
				return
			}
			if err == nil {
				finish("确认", nil)
			} else {
				finish("", err)
			}
		})
	}()
	if ch.Kind == "topsec-sso" {
		login, _ := url.Parse(ch.LoginURL)
		return box("flex-1 bg-background p-5 gap-4 justify-center",
			text("请在浏览器中完成 TopSAP 单点登录", "text-base font-semibold"),
			hostPill(cx, login.Host),
			text("认证后将自动继续连接。请勿分享本次登录链接。", "text-sm text-text-muted"),
			box("flex-row gap-2",
				ui.Button{Text: "前往浏览器登录", Icon: lucide.ExternalLink, IconSize: 13.5, Variant: ui.ButtonPrimary, OnPress: func() { cx.OpenURL(ch.LoginURL, nil) }},
				copyLinkButton(cx, "复制登录链接", ch.LoginURL)),
			box("flex-row justify-end", button("取消", false, nil, cancel)))
	}
	return box("flex-1 bg-background p-5 gap-4 justify-center",
		core.Text{Class: "text-sm", ContentFunc: hint.Get},
		imageCard(cx, ch.Image, "h-60 w-60", core.All(8)),
		text("请勿分享登录二维码。", "text-xs text-text-muted text-center"),
		box("flex-row justify-end", button("取消", false, nil, cancel)))
}

func (f challengeForm) textForm(cx *core.Scope, ctx context.Context, cancel, refresh, switchMode func(), finish finishChallenge) core.Node {
	ch := f.ch
	input := core.NewSignal(cx, "")
	submit := func() {
		if ctx.Err() != nil {
			cancel()
			return
		}
		answer := input.GetUntracked()
		if ch.Kind != "cert-password" {
			answer = strings.TrimSpace(answer)
		}
		if answer != "" {
			finish(answer, nil)
		}
	}
	body := box("flex-1 bg-background p-5 gap-3 justify-center")
	field := f.inputHint(cx, &body)
	if ch.Kind == "one_key" || ch.Kind == "portal" || f.page != nil || ch.LoginURL != "" {
		field = f.loginHint(cx, ctx, &body, finish)
	}
	entry := challengeInput(ch.Kind, input.Set, func(v string) { input.Set(v); submit() })
	switch ch.Kind {
	case "test-device", "bind-totp":
		entry.Placeholder = "请输入 6 位验证码"
	case "alert", "portal", "one_key":
		entry.Placeholder = "请输入“确认”"
	case "cas", "oauth2":
		entry.Placeholder = "请粘贴完整的 HTTPS 回调地址"
	case "radius":
		entry.Placeholder = "请输入 RADIUS 口令"
	}
	body.Children = append(body.Children, promptInput(field, entry))
	actions := box("flex-row justify-end gap-2")
	if ch.Kind == "totp" && ch.CanRebindTOTP {
		actions.Children = append(actions.Children, button("重新绑定", false, nil, func() {
			finish("/rebind", nil)
		}))
	}
	if ch.Kind == "captcha" {
		if switchMode != nil {
			actions.Children = append(actions.Children, button("改为点选", false, nil, switchMode))
		}
		actions.Children = append(actions.Children, button("换一张", false, nil, refresh))
	}
	submitLabel := "验证"
	if ch.Kind == "bind-phone" {
		submitLabel = "下一步"
	}
	actions.Children = append(actions.Children, button("取消", false, nil, cancel), button(submitLabel, true, func() bool {
		if ch.Kind == "cert-password" {
			return input.Get() == ""
		}
		return strings.TrimSpace(input.Get()) == ""
	}, submit))
	body.Children = append(body.Children, actions)
	if ch.OpenCAS != nil {
		return casChallenge(cx, ctx, ch, body, cancel, func(callback string) {
			finish(callback, nil)
		})
	}

	return body
}

func (f challengeForm) inputHint(cx *core.Scope, body *core.View) string {
	ch := f.ch
	if ch.Kind == "captcha" {
		if ch.Message != "" {
			body.Children = append(body.Children, text(ch.Message, "text-sm"))
		}
		body.Children = append(body.Children, imageCard(cx, ch.Image, "h-20 w-56", core.Symmetric(6, 12)))
	}
	if ch.Recipient != "" {
		body.Children = append(body.Children, text("短信接收号码 "+ch.Recipient, "text-sm"))
	}
	if !ch.CodeExpiresAt.IsZero() {
		body.Children = append(body.Children, codeCountdown(cx, ch.CodeExpiresAt))
	}
	field := f.label
	if ch.Kind == "bind-phone" {
		field = "手机号码"
		body.Children = append(body.Children, text("VPN 服务器允许首次绑定手机。下一步需发送短信并完成验证，手机号不会保存到本地配置。", "text-sm"))
	}
	if ch.Kind == "cert-password" {
		body.Children = append(body.Children, text("仅在本机解锁客户端证书，密码不会保存。", "text-sm"))
	}
	if ch.Kind == "spa-probe" || ch.Kind == "spa" {
		body.Children = append(body.Children, text("接入 "+ch.Message+"，输入内容不写入配置。一次性激活码换发后，新凭据会在本机加密保存。", "text-sm"))
	}
	if ch.Kind == "test-device" {
		field = "微信扫码后输入六位验证码"
		body.Children = append(body.Children, imageCard(cx, ch.Image, "h-60 w-60", core.All(8)))
	}
	if ch.Kind == "radius" && ch.Message != "" {
		body.Children = append(body.Children, text(ch.Message, "text-sm"))
	}
	if ch.Kind == "alert" {
		body.Children = append(body.Children, text(ch.Message, "text-sm"))
		field = "同意继续请输入“确认”"
	}
	if ch.Kind == "bind-totp" {
		field = "6 位动态口令"
		body.Children = append(body.Children, text("请用身份验证器扫码添加账号，再输入动态口令。二维码含密钥，请勿分享。", "text-sm"), imageCard(cx, ch.Image, "h-60 w-60", core.All(8)))
	}

	return field
}

func (f challengeForm) loginHint(cx *core.Scope, ctx context.Context, body *core.View, finish finishChallenge) string {
	ch, page, field := f.ch, f.page, f.label
	if ch.Kind == "one_key" || ch.Kind == "portal" {
		field = "同意交接请输入“确认”"
		login, _ := url.Parse(ch.LoginURL)
		body.Children = append(body.Children, text("确认使用本机官方客户端在 "+login.Host+" 上的当前账号登录。请先核对官方客户端显示的账号。", "text-sm"))
		if ch.Kind == "portal" {
			body.Children = append(body.Children, ui.Button{
				Text: "打开 VPN 服务器门户，登录并启动官方客户端", Icon: lucide.ExternalLink, IconSize: 13.5,
				Variant: ui.ButtonPrimary, Style: core.Style{AlignSelf: core.AlignStart},
				OnPress: func() { cx.OpenURL(ch.LoginURL, nil) },
			})
		}
	} else if page != nil {
		field = "完整回调地址"
		body.Children = append(body.Children,
			text("请用"+ch.Scan.Name+"扫码，在手机上确认后将自动继续登录。", "text-sm"),
			ui.Button{
				Text: "打开扫码页面", Icon: lucide.ExternalLink, IconSize: 13.5,
				Variant: ui.ButtonPrimary, Style: core.Style{AlignSelf: core.AlignStart},
				OnPress: func() { cx.OpenURL(page.URL, nil) },
			},
			text("若未自动继续，可粘贴本次登录的完整 VPN 服务器 HTTPS 回调地址。请勿分享回调地址。", "text-xs text-text-muted"))
		watchScanPage(cx, page, func(result browserlogin.Result) {
			if ctx.Err() != nil {
				return
			}
			if result.Err == nil && result.Callback == "" {
				result.Err = errors.New(ch.Scan.Name + "扫码已超时，请重新登录")
			}
			finish(result.Callback, result.Err)
		})
	} else if ch.LoginURL != "" {
		field = "完整回调地址"
		login, _ := url.Parse(ch.LoginURL)
		hint := "核对登录站点后在浏览器中登录。完成认证后，将本次 VPN 服务器 HTTPS 回调地址粘贴到下方。请勿分享回调地址。"
		if ch.Scan != nil {
			hint = "核对登录站点后，在浏览器中用" + ch.Scan.Name + "登录，再粘贴本次登录的完整 VPN 服务器 HTTPS 回调地址。请勿分享登录链接或回调地址。"
		}
		body.Children = append(body.Children,
			text(hint, "text-sm"),
			hostPill(cx, login.Host),
			box("flex-row gap-2",
				ui.Button{Text: "前往浏览器登录", Icon: lucide.ExternalLink, IconSize: 13.5, Variant: ui.ButtonPrimary, OnPress: func() { cx.OpenURL(ch.LoginURL, nil) }},
				copyLinkButton(cx, "复制登录链接", ch.LoginURL)))
	}

	return field
}
