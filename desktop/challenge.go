package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/draw"
	_ "image/gif"
	_ "image/jpeg"
	"image/png"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nsgo-dev/nsgo/base"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/desktop"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"
	"uneasyconnect/internal/atrustref/client/authchallenge"
	"uneasyconnect/internal/browserlogin"
	"uneasyconnect/internal/easyconnect"
)

func imageCard(cx *core.Scope, data []byte, sizeClass string, pad core.Edges) core.Node {
	colors := ui.ColorsOf(cx)
	return core.View{
		Style: core.Style{
			AlignSelf: core.AlignCenter, Padding: pad,
			CornerRadius: 12, BorderCurve: core.BorderCurveContinuous, BorderWidth: 1, Overflow: core.Hidden,
		},
		StyleFunc: func() core.Style {
			return core.Style{Background: core.RGB(0xffffff), BorderColor: colors.Border()}
		},
		Children: []core.Node{core.Image{Class: sizeClass, Source: core.ImageSource{Data: data}, ResizeMode: core.Contain}},
	}
}

func hostPill(cx *core.Scope, host string) core.Node {
	colors := ui.ColorsOf(cx)
	return core.View{
		Style: core.Style{
			AlignSelf: core.AlignStart, Padding: core.Symmetric(4, 10),
			CornerRadius: 6, BorderWidth: 1,
		},
		StyleFunc: func() core.Style {
			return core.Style{Background: colors.Inset(), BorderColor: colors.Line()}
		},
		Children: []core.Node{core.Text{Content: host, Class: "text-xs font-mono font-semibold", Selectable: core.SelectableOn}},
	}
}

func copyLinkButton(cx *core.Scope, label, value string) core.Node {
	colors := ui.ColorsOf(cx)
	copied := core.NewSignal(cx, false)
	copySeq := 0
	return ui.Button{
		Variant: ui.ButtonSecondary,
		Icon: func() *core.SVG {
			if copied.Get() {
				return lucide.Check()
			}
			return lucide.Copy()
		},
		IconSize: 13.5,
		Tint: func() core.Color {
			if copied.Get() {
				return colors.Up()
			}
			return colors.Muted()
		},
		TextFunc: func() string {
			if copied.Get() {
				return "已复制"
			}
			return label
		},
		OnPress: func() {
			cx.SetClipboard(value)
			copySeq++
			seq := copySeq
			copied.Set(true)
			cx.AfterFunc(1800*time.Millisecond, func() {
				if seq == copySeq {
					copied.Set(false)
				}
			})
		},
	}
}

func promptInput(label string, input base.Input) core.Node {
	input.Label, input.TestID = label, label
	input.NoAutoCorrect = true
	if input.Placeholder == "" {
		input.Placeholder = "请输入" + label
	}
	return box("gap-2", text(label, "text-sm font-semibold"), ui.Input(input))
}

func challengeInput(kind string, onChange, onSubmit func(string)) base.Input {
	entry := base.Input{AutoFocus: true, Masked: kind != "captcha", OnChange: onChange, OnSubmit: onSubmit}
	if kind == "sms" || kind == "radius" {
		entry.AutoComplete = core.AutoCompleteOneTimeCode
	}
	return entry
}

func (c *controller) PromptChallenge(ctx context.Context, path string, ch easyconnect.Challenge) (string, error) {
	if ch.LoginURL != "" || ch.Scan != nil {
		if u, err := url.Parse(ch.LoginURL); err != nil || u.Scheme != "https" || u.User != nil || u.Hostname() == "" {
			return "", errors.New("无效的登录地址")
		}
	}
	if ch.Scan.Automatic() {
		if page, err := ch.Scan.Start(ctx); err == nil {
			defer page.Close()
			return c.promptChallenge(ctx, path, ch, page)
		}
	}
	return c.promptChallenge(ctx, path, ch, nil)
}

func (c *controller) promptChallenge(ctx context.Context, path string, ch easyconnect.Challenge, page *browserlogin.Page) (string, error) {
	label := map[string]string{"spa": "SPA 安全码", "spa-probe": "SPA 安全码", "one_key": "一键登录", "portal": "浏览器会话交接", "alert": "网关策略告警", "qrcode": "扫码登录", "test-device": "设备验证", "cas": "CAS 登录", "oauth2": "HTTPS OAuth2 登录", "captcha": "图形验证码", "click-captcha": "点选验证码", "sms": "短信验证码", "totp": "动态口令", "custom-token": "自定义令牌码", "bind-totp": "绑定动态口令", "radius": "RADIUS 口令", "secondary": "选择二次认证方式", "domain": "选择认证域", "device": "解绑可信设备"}[ch.Kind]
	if ch.Kind == "sms-phone" {
		label = "选择短信接收号码"
	}
	if ch.Kind == "bind-phone" {
		label = "首次绑定手机号"
	}
	if ch.Kind == "cert-password" {
		label = "P12/PFX 证书密码"
		if ch.Message != "" {
			label = ch.Message
		}
	}
	if ch.Kind == "domain" && ch.Message != "" {
		label = "选择登录入口"
	}
	if ch.Kind == "device-apply" {
		label = "申请添加可信设备"
	}
	if ch.Kind == "topsec-sso" {
		if ch.LoginURL == "" {
			return "", errors.New("缺少 TopSAP 登录地址")
		}
		label = "TopSAP 单点登录"
	}
	if ch.Kind == "topsec-kick" {
		label = "TopSAP 登录冲突"
	}
	if ch.CanSwitchCaptcha && ch.Kind == "captcha" {
		label = "字符验证码"
	}
	if ch.Kind == "oauth2" {
		if ch.Scan != nil {
			label = ch.Scan.Name + "登录"
		} else if ch.Message != "" {
			label = ch.Message
		}
	}
	if label == "" {
		return "", errors.New("不支持的认证方式")
	}
	selection := ch.Kind == "domain" || ch.Kind == "secondary" || ch.Kind == "sms-phone" || ch.Kind == "device"
	if selection && (ch.Required < 1 || ch.Required > len(ch.Choices)) {
		return "", errors.New("无效的选项数量")
	}
	var cfg image.Config
	if ch.Kind == "qrcode" || ch.Kind == "test-device" || ch.Kind == "captcha" || ch.Kind == "click-captcha" || ch.Kind == "bind-totp" {
		var err error
		cfg, _, err = image.DecodeConfig(bytes.NewReader(ch.Image))
		if err != nil || cfg.Width < 1 || cfg.Height < 1 || cfg.Width > 2048 || cfg.Height > 2048 {
			return "", errors.New("验证码图片无效或尺寸过大")
		}
	}
	if ch.Kind == "bind-totp" || ch.Kind == "qrcode" && ch.Message != "" {
		var err error
		ch.Image, err = displayBindingQR(ch.Image)
		if err != nil {
			return "", err
		}
	}
	if (ch.Kind == "qrcode" || ch.Kind == "topsec-sso") && ch.WaitForQR == nil {
		return "", errors.New("缺少扫码登录状态查询")
	}
	result := make(chan string, 1)
	var action error
	c.app.Post(func() {
		s := c.sessions[path]
		probe := ch.Kind == "spa-probe"
		if (!probe && s == nil) || ctx.Err() != nil || c.quitting {
			result <- ""
			return
		}
		previous := ""
		if !probe {
			previous = s.state
			s.state = "等待验证"
			c.updateStatus()
		}
		var win *core.Window
		opts := desktop.WindowOptions{Title: label + " · " + c.name(path), Width: 440, Height: 300, Constraints: desktop.WindowConstraints{MinWidth: 380, MinHeight: 300}}
		if ch.Kind == "radius" || ch.Kind == "totp" || ch.Kind == "custom-token" {
			opts.Width, opts.Height = 380, 180
			opts.Constraints = desktop.WindowConstraints{MinWidth: 340, MinHeight: 180}
		}
		if ch.Kind == "sms" {
			opts.Height, opts.Constraints.MinHeight = 212, 200
			if ch.ResendSMS != nil {
				opts.Height, opts.Constraints.MinHeight = 264, 252
			}
		}
		if ch.Kind == "topsec-kick" || !ch.CodeExpiresAt.IsZero() {
			opts.Height, opts.Constraints.MinHeight = 214, 210
		}
		if ch.LoginURL != "" {
			opts.Width, opts.Height = 520, 340
			opts.Constraints.MinHeight = 320
			if ch.Kind == "one_key" || ch.Kind == "portal" {
				opts.Height, opts.Constraints.MinHeight = 280, 280
			}
		}
		if ch.Kind == "alert" || (ch.Kind == "radius" && ch.Message != "") {
			opts.Width, opts.Height = 560, 220+20*core.Points(len([]rune(ch.Message))/34)
			opts.Constraints = desktop.WindowConstraints{MinWidth: 560, MinHeight: opts.Height}
		}
		if ch.Kind == "device-apply" {
			opts.Width, opts.Height = 520, 220+20*core.Points(len([]rune(ch.Message))/28)
			opts.Constraints = desktop.WindowConstraints{MinWidth: 480, MinHeight: opts.Height}
		}
		if ch.Kind == "captcha" && ch.Message != "" {
			opts.Height, opts.Constraints.MinHeight = 372, 352
		}
		if ch.Kind == "click-captcha" {
			opts.Width, opts.Height = 500, 490
			opts.Constraints = desktop.WindowConstraints{MinWidth: opts.Width, MinHeight: opts.Height}
		}
		if ch.Kind == "qrcode" || ch.Kind == "test-device" || ch.Kind == "bind-totp" {
			opts.Width, opts.Height = 440, 540
			opts.Constraints = desktop.WindowConstraints{MinWidth: 410, MinHeight: 520}
		}
		if selection {
			opts.Width, opts.Height = 500, 148+36*core.Points(min(len(ch.Choices), 8))
			opts.Constraints.MinHeight = 180
		}
		win = c.openWindow(opts, func(cx *core.Scope) core.Node {
			var answer string
			stop := context.AfterFunc(ctx, func() { cx.Post(func() { win.Close() }) })
			cx.Cleanup(func() {
				stop()
				if !probe && c.sessions[path] == s && s.state == "等待验证" {
					if answer == "" && action == nil && ctx.Err() == nil {
						c.log(path, "已取消"+label)
						c.stop(path)
					} else {
						s.state = previous
						c.updateStatus()
					}
				}
				result <- answer
			})
			cancel := func() { win.Close() }
			refresh := func() { action = easyconnect.ErrRefreshCaptcha; win.Close() }
			var switchMode func()
			if ch.CanSwitchCaptcha {
				switchMode = func() { action = easyconnect.ErrSwitchCaptcha; win.Close() }
			}
			cx.OnKeyWith("escape", core.KeyOptions{When: core.KeyAlways}, cancel)
			if ch.Kind == "topsec-kick" {
				confirm := ui.Button{Text: "结束旧会话并登录", Variant: ui.ButtonDanger, OnPress: func() {
					if ctx.Err() == nil {
						answer = "确认"
					}
					win.Close()
				}}
				return box("flex-1 bg-background p-5 gap-4 justify-center",
					text(ch.Message, "text-sm"),
					box("flex-row justify-end gap-2", button("取消", false, nil, cancel), confirm))
			}
			if selection {
				return selectionForm(cx, ch, cancel, func(v string) {
					if ctx.Err() == nil {
						answer = v
					}
					win.Close()
				})
			}
			if ch.Kind == "click-captcha" {
				return clickCaptcha(cx, ch.Image, cfg, cancel, refresh, switchMode, func(value string) {
					if ctx.Err() == nil {
						answer = value
					}
					win.Close()
				})
			}
			if ch.Kind == "sms" && ch.ResendSMS != nil {
				return smsChallenge(cx, ctx, ch, cancel, func(code string, err error) {
					answer, action = code, err
					win.Close()
				})
			}
			body := box("flex-1 bg-background p-5 gap-3 justify-center")
			input := core.NewSignal(cx, "")
			if ch.Kind == "device-apply" {
				return box("flex-1 bg-background p-5 gap-4 justify-center",
					text(ch.Message, "text-sm"),
					promptInput("申请理由", base.Input{AutoFocus: true, OnChange: input.Set}),
					box("flex-row justify-end gap-2", button("取消", false, nil, cancel),
						button("提交申请", true, func() bool { return !authchallenge.ValidDeviceReason(input.Get()) }, func() {
							if v := strings.TrimSpace(input.GetUntracked()); ctx.Err() == nil && authchallenge.ValidDeviceReason(v) {
								answer = v
								win.Close()
							}
						})))
			}
			submit := func() {
				if ctx.Err() != nil {
					cancel()
					return
				}
				answer = input.GetUntracked()
				if ch.Kind != "cert-password" {
					answer = strings.TrimSpace(answer)
				}
				if answer != "" {
					win.Close()
				}
			}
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
			field := label
			if ch.Kind == "bind-phone" {
				field = "手机号码"
				body.Children = append(body.Children, text("网关允许首次绑定手机。下一步需发送短信并完成验证，手机号不会保存到本地配置。", "text-sm"))
			}
			if ch.Kind == "cert-password" {
				body.Children = append(body.Children, text("仅在本机解锁客户端证书，密码不会保存。", "text-sm"))
			}
			if probe || ch.Kind == "spa" {
				body.Children = append(body.Children, text("接入 "+ch.Message+"，输入内容不写入配置。一次性激活码换发后，新凭据会在本机加密保存。", "text-sm"))
			}
			if ch.Kind == "qrcode" || ch.Kind == "topsec-sso" {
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
							answer = "确认"
						} else {
							action = err
						}
						win.Close()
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
			if ch.Kind == "one_key" || ch.Kind == "portal" {
				field = "同意交接请输入“确认”"
				login, _ := url.Parse(ch.LoginURL)
				body.Children = append(body.Children, text("确认使用本机官方客户端在 "+login.Host+" 上的当前账号登录。请先核对官方客户端显示的账号。", "text-sm"))
				if ch.Kind == "portal" {
					body.Children = append(body.Children, ui.Button{
						Text: "打开网关门户，登录并启动官方客户端", Icon: lucide.ExternalLink, IconSize: 13.5,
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
					text("若未自动继续，可粘贴本次登录的完整 HTTPS 网关回调地址。请勿分享回调地址。", "text-xs text-text-muted"))
				watchScanPage(cx, page, func(result browserlogin.Result) {
					if ctx.Err() != nil {
						return
					}
					if result.Err != nil {
						action = result.Err
					} else if result.Callback == "" {
						action = errors.New(ch.Scan.Name + "扫码已超时，请重新登录")
					}
					answer = result.Callback
					win.Close()
				})
			} else if ch.LoginURL != "" {
				field = "完整回调地址"
				login, _ := url.Parse(ch.LoginURL)
				hint := "核对登录站点后在浏览器中登录。完成认证后，将本次 HTTPS 网关回调地址粘贴到下方。请勿分享回调地址。"
				if ch.Scan != nil {
					hint = "核对登录站点后，在浏览器中用" + ch.Scan.Name + "登录，再粘贴本次登录的完整 HTTPS 网关回调地址。请勿分享登录链接或回调地址。"
				}
				body.Children = append(body.Children,
					text(hint, "text-sm"),
					hostPill(cx, login.Host),
					box("flex-row gap-2",
						ui.Button{Text: "前往浏览器登录", Icon: lucide.ExternalLink, IconSize: 13.5, Variant: ui.ButtonPrimary, OnPress: func() { cx.OpenURL(ch.LoginURL, nil) }},
						copyLinkButton(cx, "复制登录链接", ch.LoginURL)))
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
					if ctx.Err() == nil {
						answer = "/rebind"
					}
					win.Close()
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
					answer = callback
					win.Close()
				})
			}
			return body
		})
	})
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case answer := <-result:
		if action != nil {
			return "", action
		}
		if answer == "" {
			return "", context.Canceled
		}
		return answer, nil
	}
}

// The window owns the listener. Closing it also discards queued callbacks
// after a manual answer or cancellation.
func watchScanPage(cx *core.Scope, page *browserlogin.Page, receive func(browserlogin.Result)) {
	done := cx.Context().Done()
	go func() {
		select {
		case <-done:
		case callback := <-page.Callback:
			cx.Post(func() { receive(callback) })
		}
	}()
}

// Give each module an integer number of pixels and a four-module quiet zone.
func displayBindingQR(data []byte) ([]byte, error) {
	src, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	n := src.Bounds().Dx()
	if n <= 0 || n != src.Bounds().Dy() || n > 177 {
		return nil, errors.New("无效的动态口令二维码")
	}
	const width = 512
	scale := width / (n + 8)
	offset := (width - scale*n) / 2
	dst := image.NewGray(image.Rect(0, 0, width, width))
	draw.Draw(dst, dst.Bounds(), image.White, image.Point{}, draw.Src)
	for y := 0; y < n; y++ {
		for x := 0; x < n; x++ {
			if color.GrayModel.Convert(src.At(x, y)).(color.Gray).Y < 128 {
				left, top := offset+x*scale, offset+y*scale
				draw.Draw(dst, image.Rect(left, top, left+scale, top+scale), image.Black, image.Point{}, draw.Src)
			}
		}
	}
	var out bytes.Buffer
	if err := png.Encode(&out, dst); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func selectionForm(cx *core.Scope, ch easyconnect.Challenge, cancel func(), submit func(string)) core.Node {
	title, action := "请选择认证域", "继续登录"
	if ch.Kind == "domain" && ch.Message != "" {
		title = ch.Message
	}
	variant := ui.ButtonPrimary
	if ch.Kind == "secondary" {
		title = "请选择二次认证方式"
	}
	if ch.Kind == "sms-phone" {
		title = "请选择短信接收号码。切换后需重新发送验证码。"
		action = "下一步"
	}
	if ch.Kind == "device" {
		title = fmt.Sprintf("可信设备已达上限。请选择 %d 台旧设备，确认后将解除绑定。", ch.Required)
		action = "确认解绑"
		variant = ui.ButtonDanger
	}
	colors := ui.ColorsOf(cx)
	selected := core.NewSignalFunc(cx, []int{}, slices.Equal[[]int])
	footer := core.View{
		Style: core.Style{
			Direction: core.Row, AlignItems: core.AlignCenter, JustifyContent: core.JustifyEnd,
			Gap: 8, Padding: core.Edges{Top: 12}, Borders: core.Edges{Top: 1}, FlexShrink: core.NoShrink,
		},
		StyleFunc: func() core.Style { return core.Style{BorderColor: colors.Line()} },
	}
	var remember *core.Signal[bool]
	if ch.Kind == "domain" && ch.RememberDomain != nil {
		remember = core.NewSignal(cx, *ch.RememberDomain)
		footer.Children = append(footer.Children, ui.Checkbox{
			TestID: "记住认证域", Text: "记住认证域", Checked: remember.Get, OnChange: remember.Set,
		}, box("flex-1"))
	}
	rows := box("gap-3")
	for i, label := range ch.Choices {
		id := "option-" + strconv.Itoa(i+1)
		checked := func() bool { return slices.Contains(selected.Get(), i) }
		if ch.Kind == "domain" || ch.Kind == "secondary" || ch.Kind == "sms-phone" {
			rows.Children = append(rows.Children, ui.Radio{TestID: id, Text: label, Checked: checked, OnChange: func(on bool) {
				if on {
					selected.Set([]int{i})
				}
			}})
		} else {
			rows.Children = append(rows.Children, ui.Checkbox{TestID: id, Text: label, Checked: checked, Disabled: func() bool { return !checked() && len(selected.Get()) >= ch.Required }, OnChange: func(on bool) {
				v := slices.Clone(selected.GetUntracked())
				if on {
					v = append(v, i)
				} else {
					v = slices.DeleteFunc(v, func(n int) bool { return n == i })
				}
				selected.Set(v)
			}})
		}
	}
	confirm := ui.Button{Text: action, Variant: variant, Disabled: func() bool { return len(selected.Get()) != ch.Required }, OnPress: func() {
		var numbers []string
		for _, n := range selected.GetUntracked() {
			numbers = append(numbers, strconv.Itoa(n+1))
		}
		if len(numbers) == ch.Required {
			if remember != nil {
				*ch.RememberDomain = remember.GetUntracked()
			}
			submit(strings.Join(numbers, ","))
		}
	}}
	footer.Children = append(footer.Children, button("取消", false, nil, cancel), confirm)
	return box("flex-1 bg-background p-5 gap-4", text(title, "text-sm font-semibold"), core.Scroll{Class: "flex-1", Children: []core.Node{rows}}, footer)
}
