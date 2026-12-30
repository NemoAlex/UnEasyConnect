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

	"uneasyconnect/internal/browserlogin"
	"uneasyconnect/internal/protocol"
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
	var field core.Node = ui.Input(input)
	if input.Masked && input.AutoFocus {
		field = securePrompt(input)
	}
	return box("gap-2", text(label, "text-sm font-semibold"), field)
}

type securePrompt base.Input

func (p securePrompt) Render(cx *core.Scope) core.Node {
	env := cx.Env()
	if env.OS() != core.OSMacOS {
		return ui.Input(p)
	}

	// NSGo #7217: focusing before AppKit activates the window can enable
	// Secure Event Input twice. Keep the ref and one-shot effect per mount.
	p.AutoFocus = false
	if p.Ref == nil {
		p.Ref = &core.Ref{}
	}
	pending := p.Ref
	cx.Effect(func() {
		if pending == nil || !env.WindowFocused() || env.Lifecycle() != core.LifecycleActive {
			return
		}
		ref := pending
		pending = nil
		if core.FocusedRef(cx) == nil {
			ref.Focus()
		}
	})
	return ui.Input(p)
}

func challengeInput(kind string, onChange, onSubmit func(string)) base.Input {
	entry := base.Input{AutoFocus: true, Masked: kind != "captcha", OnChange: onChange, OnSubmit: onSubmit}
	if kind == "sms" || kind == "radius" {
		entry.AutoComplete = core.AutoCompleteOneTimeCode
	}
	return entry
}

func (c *controller) PromptChallenge(ctx context.Context, path string, ch protocol.Challenge) (string, error) {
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

type challengeForm struct {
	ch        protocol.Challenge
	page      *browserlogin.Page
	label     string
	selection bool
	image     image.Config
}
type challengeResult struct {
	answer string
	action error
}

func prepareChallenge(ch protocol.Challenge, page *browserlogin.Page) (challengeForm, error) {
	label := map[string]string{"spa": "SPA 安全码", "spa-probe": "SPA 安全码", "one_key": "一键登录", "portal": "浏览器会话交接", "alert": "VPN 服务器策略告警", "qrcode": "扫码登录", "test-device": "设备验证", "cas": "CAS 登录", "oauth2": "HTTPS OAuth2 登录", "captcha": "图形验证码", "click-captcha": "点选验证码", "sms": "短信验证码", "totp": "动态口令", "custom-token": "自定义令牌码", "bind-totp": "绑定动态口令", "radius": "RADIUS 口令", "secondary": "选择二次认证方式", "domain": "选择认证域", "device": "解绑可信设备"}[ch.Kind]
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
			return challengeForm{}, errors.New("缺少 TopSAP 登录地址")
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
		return challengeForm{}, errors.New("不支持的认证方式")
	}
	selection := ch.Kind == "domain" || ch.Kind == "secondary" || ch.Kind == "sms-phone" || ch.Kind == "device"
	if selection && (ch.Required < 1 || ch.Required > len(ch.Choices)) {
		return challengeForm{}, errors.New("无效的选项数量")
	}
	var cfg image.Config
	if ch.Kind == "qrcode" || ch.Kind == "test-device" || ch.Kind == "captcha" || ch.Kind == "click-captcha" || ch.Kind == "bind-totp" {
		var err error
		cfg, _, err = image.DecodeConfig(bytes.NewReader(ch.Image))
		if err != nil || cfg.Width < 1 || cfg.Height < 1 || cfg.Width > 2048 || cfg.Height > 2048 {
			return challengeForm{}, errors.New("验证码图片无效或尺寸过大")
		}
	}
	if ch.Kind == "bind-totp" || ch.Kind == "qrcode" && ch.Message != "" {
		var err error
		ch.Image, err = displayBindingQR(ch.Image)
		if err != nil {
			return challengeForm{}, err
		}
	}
	if (ch.Kind == "qrcode" || ch.Kind == "topsec-sso") && ch.WaitForQR == nil {
		return challengeForm{}, errors.New("缺少扫码登录状态查询")
	}

	return challengeForm{ch: ch, page: page, label: label, selection: selection, image: cfg}, nil
}

func (f challengeForm) windowOptions(name string) desktop.WindowOptions {
	ch := f.ch
	opts := desktop.WindowOptions{Title: f.label + " · " + name, Width: 440, Height: 300, Constraints: desktop.WindowConstraints{MinWidth: 380, MinHeight: 300}}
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
	if f.selection {
		opts.Width, opts.Height = 500, 148+36*core.Points(min(len(ch.Choices), 8))
		opts.Constraints.MinHeight = 180
	}

	return opts
}

func (c *controller) promptChallenge(ctx context.Context, path string, ch protocol.Challenge, page *browserlogin.Page) (string, error) {
	form, err := prepareChallenge(ch, page)
	if err != nil {
		return "", err
	}
	result := make(chan challengeResult, 1)
	c.app.Post(func() {
		s := c.sessions[path]
		probe := form.ch.Kind == "spa-probe"
		if (!probe && s == nil) || ctx.Err() != nil || c.quitting {
			result <- challengeResult{}
			return
		}
		previous := ""
		if !probe {
			previous = s.state
			s.state = "等待验证"
			c.updateStatus()
		}
		var win *core.Window
		opts := form.windowOptions(c.name(path))
		win = c.openWindow(opts, func(cx *core.Scope) core.Node {
			var response challengeResult
			stop := context.AfterFunc(ctx, func() { cx.Post(func() { win.Close() }) })
			cx.Cleanup(func() {
				stop()
				if !probe && c.sessions[path] == s && s.state == "等待验证" {
					if response.answer == "" && response.action == nil && ctx.Err() == nil {
						c.log(path, "已取消"+form.label)
						c.stop(path)
					} else {
						s.state = previous
						c.updateStatus()
					}
				}
				result <- response
			})
			cancel := func() { win.Close() }

			cx.OnKeyWith("escape", core.KeyOptions{When: core.KeyAlways}, cancel)
			return form.render(cx, ctx, cancel, func(value string, err error) {
				if ctx.Err() == nil {
					response = challengeResult{value, err}
				}
				win.Close()
			})
		})
	})
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case r := <-result:
		if r.action != nil {
			return "", r.action
		}
		if r.answer == "" {
			return "", context.Canceled
		}
		return r.answer, nil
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

func selectionForm(cx *core.Scope, ch protocol.Challenge, cancel func(), submit func(string)) core.Node {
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
