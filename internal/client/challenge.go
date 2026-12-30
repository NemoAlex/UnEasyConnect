package client

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image/png"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/term"

	"uneasyconnect/internal/atrust"
	diag "uneasyconnect/internal/diagnostic"
	"uneasyconnect/internal/protocol"
)

type ChallengeUI interface {
	PromptChallenge(context.Context, string, protocol.Challenge) (string, error)
}

// challengeState is cleared immediately after login and on every exit
// from an attempt, even when a protocol fails during setup.
type challengeState struct{ captchaWeb *captchaServer }

func (cfg *Config) challenge(ctx context.Context, ch protocol.Challenge) (answer string, err error) {
	diag.Printf(ctx, "challenge.begin kind=%s choices=%d", ch.Kind, len(ch.Choices))
	defer func() {
		result := diag.Result(err)
		switch {
		case errors.Is(err, protocol.ErrSwitchCaptcha):
			result = "switch"
		case errors.Is(err, protocol.ErrRefreshCaptcha):
			result = "refresh"
		}
		diag.Printf(ctx, "challenge.end kind=%s result=%s", ch.Kind, result)
	}()
	if cfg.session != nil && cfg.session.manager.ChallengeUI != nil {
		answer, err := cfg.session.manager.ChallengeUI.PromptChallenge(ctx, cfg.profilePath, ch)
		if err != nil {
			return "", &stopReconnectError{err}
		}
		return answer, err
	}
	if answer, err, handled := cfg.promptCaptchaInBrowser(ctx, ch); handled {
		if err != nil {
			return "", &stopReconnectError{err}
		}
		return answer, nil
	}
	if cfg.captchaWeb != nil {
		cfg.captchaWeb.notifyTerminalStep(ch.Kind)
	}
	return authenticationChallenge(ctx, ch)
}

func (cfg *Config) promptCaptchaInBrowser(ctx context.Context, ch protocol.Challenge) (string, error, bool) {
	if ch.Kind != "captcha" && ch.Kind != "click-captcha" {
		return "", nil, false
	}
	if useTerminalCaptcha(ctx) {
		return "", nil, false
	}
	if err := ctx.Err(); err != nil {
		return "", err, true
	}
	interactive := isInteractiveTerminal()
	if cfg.captchaWeb == nil {
		cs, err := startCaptchaServer()
		if err != nil {
			fmt.Fprintln(os.Stderr, "启动本地验证码页面失败，改为终端输入：", err)
			return "", nil, false
		}
		cfg.captchaWeb = cs
		prefix := ""
		if s, ok := ctx.Value(sessionKey{}).(*session); ok {
			prefix = "[" + s.label + "] "
		}
		fmt.Fprintf(os.Stderr, "%s验证码页面已启动，请在浏览器中打开以下任意地址完成验证（按 Ctrl+C 取消）：\n", prefix)
		for _, u := range cs.URLs() {
			fmt.Fprintf(os.Stderr, "  %s\n", u)
		}
		fmt.Fprintf(os.Stderr, "%s若无法访问网页，可在启动时添加 -captcha terminal 改用终端输入。\n", prefix)
		if !interactive {
			cs.deadline = time.Now().Add(3 * time.Minute)
			fmt.Fprintln(os.Stderr, prefix+"验证码链接含临时凭据，请勿分享。请在 3 分钟内完成验证，刷新不延长时限。")
		} else if hasGraphicalSession() {
			if err := openBrowserFunc(cs.URL()); err != nil {
				fmt.Fprintf(os.Stderr, "%s未能自动打开默认浏览器（%v），请手动访问上述地址完成验证。\n", prefix, err)
			}
		}
	}
	if deadline := cfg.captchaWeb.deadline; !deadline.IsZero() {
		limited, cancel := context.WithDeadline(ctx, deadline)
		defer cancel()
		answer, err := cfg.captchaWeb.prompt(limited, ch)
		if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
			cfg.closeCaptchaWeb(false)
			return "", fmt.Errorf("图片验证超过 3 分钟，请重新连接: %w", err), true
		}
		return answer, err, true
	}
	answer, err := cfg.captchaWeb.prompt(ctx, ch)
	return answer, err, true
}

func (cfg *Config) closeCaptchaWeb(ok bool) {
	if cfg.captchaWeb == nil {
		return
	}
	cs := cfg.captchaWeb
	cfg.captchaWeb = nil
	cs.finish(ok)
}

func authenticationChallenge(ctx context.Context, ch protocol.Challenge) (answer string, err error) {
	defer func() {
		if err != nil {
			err = &stopReconnectError{err}
		}
	}()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if !isInteractiveTerminal() {
		if ch.Kind == "spa" {
			return "", errors.New("请配置 vpn.atrust.spa_code 或使用交互式终端")
		}
		if ch.Kind == "domain" {
			return "", errors.New("多个认证域，请配置 vpn.atrust.auth_domain 或使用交互式终端")
		}
		return "", errors.New("additional authentication requires an interactive terminal")
	}
	prompt, err := beginPrompt(ctx)
	if err != nil {
		return "", err
	}
	defer prompt.close()
	if ch.Kind == "captcha" || ch.Kind == "click-captcha" {
		f, err := os.CreateTemp("", "uneasyconnect-captcha-*")
		if err != nil {
			return "", err
		}
		defer os.Remove(f.Name())
		if _, err = f.Write(ch.Image); err != nil {
			f.Close()
			return "", err
		}
		f.Close()
		if ch.Kind == "captcha" && ch.Message != "" {
			fmt.Fprintln(os.Stderr, policyText(ch.Message))
		}
		fmt.Fprintln(os.Stderr, "请打开验证码图片", f.Name(), "（输入 /refresh 换一张）")
		if ch.CanSwitchCaptcha {
			if ch.Kind == "captcha" {
				fmt.Fprintln(os.Stderr, "输入 /click 切换为点选验证码。")
			} else {
				fmt.Fprintln(os.Stderr, "输入 /text 切换为字符验证码。")
			}
		}
	}
	fd := int(os.Stdin.Fd())
	state, err := term.GetState(fd)
	if err != nil {
		return "", err
	}
	defer term.Restore(fd, state)
	if ch.Kind == "domain" || ch.Kind == "secondary" || ch.Kind == "sms-phone" || ch.Kind == "device" {
		return promptSelection(ch, os.Stderr, func() (string, error) { return prompt.read(ctx, fd) })
	}
	if ch.Kind == "device-apply" {
		if !term.IsTerminal(int(os.Stderr.Fd())) {
			return "", errors.New("请在交互式终端查看可信设备申请提示")
		}
		return promptDeviceReason(ch, os.Stderr, func() (string, error) { return prompt.read(ctx, fd) })
	}
	if ch.Kind == "topsec-kick" {
		if !term.IsTerminal(int(os.Stderr.Fd())) {
			return "", errors.New("请在交互式终端查看 TopSAP 登录冲突提示")
		}
		fmt.Fprintf(os.Stderr, "%s\n输入“确认”结束旧会话并登录，其他输入取消：", policyText(ch.Message))
		return prompt.read(ctx, fd)
	}
	if ch.Kind == "one_key" || ch.Kind == "portal" {
		fmt.Fprintf(os.Stderr, "请确认本机官方客户端已登录 %s，核对账号后输入“确认”授权交接：", ch.LoginURL)
		return prompt.read(ctx, fd)
	}
	if ch.LoginURL != "" {
		if !term.IsTerminal(int(os.Stderr.Fd())) {
			return "", errors.New("请在交互式终端显示登录链接，不能重定向到文件")
		}
		if ch.Kind == "topsec-sso" || ch.Kind == "oauth2" && ch.OpenCAS != nil {
			fmt.Fprint(os.Stderr, "\033[?1049h\033[2J\033[H")
			defer fmt.Fprint(os.Stderr, "\033[?1049l")
		}
		if ch.Kind == "topsec-sso" {
			return terminalTopsecSSO(ch, hasGraphicalSession(), os.Stderr)
		}
		if ch.OpenCAS != nil {
			if callback, err := terminalCAS(ctx, ch, hasGraphicalSession(), os.Stderr); err != nil || callback != "" {
				return callback, err
			}
		}
		if ch.Scan.Automatic() && os.Getenv("SSH_CONNECTION") == "" {
			if page, err := ch.Scan.Start(ctx); err == nil {
				defer page.Close()
				fmt.Fprintf(os.Stderr, "请在本机浏览器中打开以下链接，用%s扫码确认后将自动继续。请勿分享链接。\n%s\n", ch.Scan.Name, page.URL)
				result := <-page.Callback
				if ctx.Err() != nil {
					return "", ctx.Err()
				}
				if result.Err != nil {
					return "", result.Err
				}
				if result.Callback == "" {
					return "", errors.New(ch.Scan.Name + "扫码已超时，请重新登录")
				}
				return result.Callback, nil
			}
		}
		fmt.Fprintf(os.Stderr, "请核对登录站点并在浏览器中打开以下链接：\n%s\n粘贴本次登录的完整 VPN 服务器 HTTPS 回调地址（输入隐藏，留空取消，请勿分享）：", ch.LoginURL)
		return prompt.read(ctx, fd)
	}
	if ch.Kind == "radius" && ch.Message != "" {
		if !term.IsTerminal(int(os.Stderr.Fd())) {
			return "", errors.New("请在交互式终端查看 RADIUS 挑战")
		}
		fmt.Fprintln(os.Stderr, "VPN 服务器 RADIUS 挑战  "+policyText(ch.Message))
		fmt.Fprint(os.Stderr, "请输入回答（输入隐藏）：")
		return prompt.read(ctx, fd)
	}
	if ch.Kind == "bind-phone" {
		fmt.Fprint(os.Stderr, "首次绑定手机。验证通过后 VPN 服务器会绑定此号码。请输入手机号（输入隐藏，留空取消）：")
		return prompt.read(ctx, fd)
	}
	if ch.Kind == "cert-password" {
		label := "P12/PFX 证书密码"
		if ch.Message != "" {
			label = ch.Message
		}
		fmt.Fprintf(os.Stderr, "请输入%s（输入隐藏，仅本次使用）：", label)
		return prompt.read(ctx, fd)
	}
	if ch.Kind == "spa" {
		fmt.Fprintf(os.Stderr, "SPA 安全码（%s，输入隐藏，不写入配置，换发凭据在本机加密保存）：", ch.Message)
		return prompt.read(ctx, fd)
	}
	if ch.Recipient != "" {
		fmt.Fprintln(os.Stderr, "短信接收号码", ch.Recipient)
	}
	if !ch.CodeExpiresAt.IsZero() {
		remaining := time.Until(ch.CodeExpiresAt)
		if remaining <= 0 {
			return "", context.DeadlineExceeded
		}
		fmt.Fprintf(os.Stderr, "验证码将在 %d 秒后过期。\n", 1+(remaining-1)/time.Second)
	}
	if ch.Kind == "sms" {
		return promptSMS(ch, os.Stderr, func() (string, error) { return prompt.read(ctx, fd) })
	}
	if ch.Kind == "totp" && ch.CanRebindTOTP {
		fmt.Fprintln(os.Stderr, "如需重新绑定身份验证器，请输入 /rebind。")
	}
	if ch.Kind == "alert" {
		fmt.Fprintf(os.Stderr, "VPN 服务器策略告警：%s\n同意继续请输入“确认”：", policyText(ch.Message))
	} else if ch.Kind == "test-device" || ch.Kind == "qrcode" {
		if !term.IsTerminal(int(os.Stderr.Fd())) {
			return "", errors.New("不能重定向登录二维码")
		}
		if err := printGatewayQR(os.Stderr, ch.Image); err != nil {
			return "", err
		}
		defer fmt.Fprint(os.Stderr, "\033[?1049l")
		if ch.Kind == "qrcode" {
			return waitForPhoneApproval(ch, os.Stderr)
		} else {
			fmt.Fprint(os.Stderr, "请用微信扫码并输入六位验证码：")
		}
	} else if ch.Kind == "bind-totp" {
		if !term.IsTerminal(int(os.Stderr.Fd())) {
			return "", errors.New("请在交互式终端显示绑定二维码，不能重定向到文件")
		}
		if err := printBindingQR(os.Stderr, ch.Image); err != nil {
			return "", err
		}
		defer fmt.Fprint(os.Stderr, "\033[?1049l")
		fmt.Fprint(os.Stderr, "请输入 6 位动态口令：")
	} else if ch.Kind == "custom-token" {
		fmt.Fprint(os.Stderr, "请输入令牌设备上的动态口令：")
	} else if ch.Kind == "totp" {
		fmt.Fprint(os.Stderr, "请输入 6 位动态口令：")
	} else if ch.Kind == "radius" {
		fmt.Fprint(os.Stderr, "请输入 RADIUS 口令：")
	} else if ch.Kind == "click-captcha" {
		fmt.Fprint(os.Stderr, "请按顺序输入原图坐标，例如 [[12,34],[56,78]]：")
	} else if ch.Kind == "captcha" {
		fmt.Fprint(os.Stderr, "请输入图中字符：")
	} else {
		fmt.Fprintf(os.Stderr, "%s code: ", ch.Kind)
	}
	answer, err = prompt.read(ctx, fd)
	return challengeAnswer(ch, answer, err)
}

// Keep the same terminal slot until a code is entered or this challenge ends.
func promptSMS(ch protocol.Challenge, out io.Writer, read func() (string, error)) (string, error) {
	status := ch.SMSStatus
	for {
		if status.Message != "" {
			fmt.Fprintln(out, status.Message)
		}
		switch wait := time.Until(status.RetryAt); {
		case status.RequiresSend && (ch.ResendSMS == nil || status.Disabled):
			return "", errors.New("无法向所选号码发送短信，请重新登录")
		case status.RequiresSend && wait > 0:
			fmt.Fprintf(out, "%d 秒后可输入 /resend 向该号码发送验证码：", (wait-1)/time.Second+1)
		case status.RequiresSend:
			fmt.Fprint(out, "输入 /resend 向该号码发送验证码，留空取消：")
		case ch.ResendSMS == nil || status.Disabled:
			fmt.Fprint(out, "请输入短信验证码：")
		case wait > 0:
			seconds := (wait-1)/time.Second + 1
			fmt.Fprintf(out, "请输入短信验证码，%d 秒后可输入 /resend 重新发送：", seconds)
		default:
			fmt.Fprint(out, "请输入短信验证码，输入 /resend 重新发送：")
		}
		code, err := read()
		if err != nil {
			return "", err
		}
		if strings.TrimSpace(code) != "/resend" {
			if status.RequiresSend {
				if strings.TrimSpace(code) == "" {
					return "", context.Canceled
				}
				continue
			}
			return code, nil
		}
		if ch.ResendSMS == nil || status.Disabled {
			status.Message = "本次验证无法重新发送短信"
			continue
		}
		if time.Now().Before(status.RetryAt) {
			status.Message = ""
			continue
		}
		fmt.Fprintln(out, "正在请求 VPN 服务器发送短信…")
		status, err = ch.ResendSMS()
		if err != nil {
			return "", err
		}
	}
}

func waitForPhoneApproval(ch protocol.Challenge, out io.Writer) (string, error) {
	if ch.WaitForQR == nil {
		return "", errors.New("缺少扫码登录状态查询")
	}
	if ch.Message != "" {
		fmt.Fprintln(out, "请用手机 TopSAP 扫码确认，Ctrl+C 取消")
	} else {
		fmt.Fprintln(out, "请用手机扫码确认，Ctrl+C 取消")
	}
	if err := ch.WaitForQR(func() {
		fmt.Fprintln(out, "扫码成功，请在手机上确认登录。")
	}); err != nil {
		return "", err
	}
	return "确认", nil
}

func challengeAnswer(ch protocol.Challenge, answer string, err error) (string, error) {
	if ch.CanSwitchCaptcha && err == nil {
		cmd := strings.TrimSpace(answer)
		if ch.Kind == "captcha" && cmd == "/click" || ch.Kind == "click-captcha" && cmd == "/text" {
			return "", protocol.ErrSwitchCaptcha
		}
	}
	return terminalAnswer(ch.Kind, answer, err)
}

func terminalAnswer(kind, answer string, err error) (string, error) {
	if err == nil && (kind == "captcha" || kind == "click-captcha") && strings.TrimSpace(answer) == "/refresh" {
		return "", protocol.ErrRefreshCaptcha
	}
	return answer, err
}

// All protocols share stdin. If cancellation interrupts a blocking read,
// retain the slot until that reader exits so it cannot consume another answer.
var terminalSlot = make(chan struct{}, 1)

type terminalPrompt struct{ pending chan struct{} }

func beginPrompt(ctx context.Context) (*terminalPrompt, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case terminalSlot <- struct{}{}:
	}
	if err := ctx.Err(); err != nil {
		<-terminalSlot
		return nil, err
	}
	if s, ok := ctx.Value(sessionKey{}).(*session); ok {
		fmt.Fprintf(os.Stderr, "[%s] ", s.label)
	}
	return &terminalPrompt{}, nil
}
func (p *terminalPrompt) close() {
	if p.pending == nil {
		<-terminalSlot
		return
	}
	go func() { <-p.pending; <-terminalSlot }()
}
func (p *terminalPrompt) read(ctx context.Context, fd int) (string, error) {
	type result struct {
		value []byte
		err   error
	}
	done := make(chan result, 1)
	pending := make(chan struct{})
	go func() { defer close(pending); b, e := term.ReadPassword(fd); done <- result{b, e} }()
	defer fmt.Fprintln(os.Stderr)
	select {
	case <-ctx.Done():
		p.pending = pending
		return "", ctx.Err()
	case r := <-done:
		if r.err != nil {
			return "", errors.New("cannot read terminal input")
		}
		return string(r.value), ctx.Err()
	}
}

func promptDeviceReason(ch protocol.Challenge, out io.Writer, read func() (string, error)) (string, error) {
	fmt.Fprintln(out, policyText(ch.Message))
	for {
		fmt.Fprint(out, "申请理由（输入隐藏，回车提交，留空取消）：")
		value, err := read()
		if err != nil {
			return "", err
		}
		value = strings.TrimSpace(value)
		if value == "" {
			return "", context.Canceled
		}
		if atrust.ValidDeviceReason(value) {
			return value, nil
		}
		fmt.Fprintln(out, "申请理由需为 5 至 1024 个字符，不能包含控制字符。")
	}
}

func promptSelection(ch protocol.Challenge, out io.Writer, read func() (string, error)) (string, error) {
	if ch.Required < 1 || ch.Required > len(ch.Choices) {
		return "", errors.New("无效的选项数量")
	}
	if ch.Kind == "secondary" {
		fmt.Fprintln(out, "请选择二次认证方式")
	} else if ch.Kind == "sms-phone" {
		fmt.Fprintln(out, "请选择短信接收号码。切换后需重新发送验证码。")
	} else if ch.Kind == "domain" {
		if ch.Message != "" {
			fmt.Fprintln(out, ch.Message)
		} else {
			fmt.Fprintln(out, "请选择认证域")
		}
	} else {
		fmt.Fprintf(out, "可信设备数量已达上限，请选择 %d 台旧设备解绑。\n", ch.Required)
	}
	for i, label := range ch.Choices {
		fmt.Fprintf(out, "%d) %s\n", i+1, label)
	}
	prompt := "输入编号（多个用英文逗号分隔，留空取消）："
	if ch.Kind == "sms-phone" {
		prompt = "输入编号（留空取消）："
	}
	if ch.RememberDomain != nil {
		prompt = "输入编号并在登录成功后记住认证域（!编号仅本次使用，留空取消）："
	}
	for {
		fmt.Fprint(out, prompt)
		line, err := read()
		if err != nil {
			return "", err
		}
		line = strings.TrimSpace(line)
		if line == "" {
			return "", context.Canceled
		}
		if ch.RememberDomain != nil {
			*ch.RememberDomain = !strings.HasPrefix(line, "!")
			line = strings.TrimSpace(strings.TrimPrefix(line, "!"))
		}
		seen := map[int]bool{}
		var labels []string
		parts := strings.Split(line, ",")
		for _, v := range parts {
			n, e := strconv.Atoi(strings.TrimSpace(v))
			if e != nil || n < 1 || n > len(ch.Choices) || seen[n] {
				break
			}
			seen[n] = true
			labels = append(labels, ch.Choices[n-1])
		}
		if len(labels) != ch.Required || len(labels) != len(parts) {
			fmt.Fprintln(out, "请按要求输入有效且不重复的编号。")
			continue
		}
		if ch.Kind == "device" {
			fmt.Fprintf(out, "将解绑以下设备：\n%s\n确认解绑？[y/N] ", strings.Join(labels, "\n"))
			yes, err := read()
			if err != nil {
				return "", err
			}
			if !strings.EqualFold(strings.TrimSpace(yes), "y") {
				return "", context.Canceled
			}
		}
		return line, nil
	}
}

// Render in the terminal's alternate screen. Never save the enrollment
// image as a captcha file or print the otpauth URL in scrollback.
func printBindingQR(out io.Writer, data []byte) error {
	return printQR(out, data, "请用身份验证器扫码，请勿分享二维码。")
}
func printQR(out io.Writer, data []byte, title string) error {
	img, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		return errors.New("无法显示动态口令二维码")
	}
	n := img.Bounds().Dx()
	if n != img.Bounds().Dy() || n > 177 {
		return errors.New("动态口令二维码尺寸无效")
	}
	if file, ok := out.(*os.File); ok {
		if width, height, err := term.GetSize(int(file.Fd())); err == nil && (width < n+9 || height < (n+9)/2+3) {
			return fmt.Errorf("请将终端放大到至少 %d 列、%d 行后重新连接，或使用桌面版绑定", n+9, (n+9)/2+3)
		}
	}
	var b strings.Builder
	b.WriteString("\033[?1049h\033[2J\033[H" + title + "\n")
	black := func(x, y int) bool {
		if x < 0 || y < 0 || x >= n || y >= n {
			return false
		}
		r, _, _, _ := img.At(x, y).RGBA()
		return r < 32768
	}
	for y := -4; y < n+4; y += 2 {
		b.WriteString("\033[30;107m")
		for x := -4; x < n+4; x++ {
			switch a, z := black(x, y), black(x, y+1); {
			case a && z:
				b.WriteRune('█')
			case a:
				b.WriteRune('▀')
			case z:
				b.WriteRune('▄')
			default:
				b.WriteByte(' ')
			}
		}
		b.WriteString("\033[0m\n")
	}
	_, err = io.WriteString(out, b.String())
	return err
}

func terminalCAS(ctx context.Context, ch protocol.Challenge, gui bool, out io.Writer) (string, error) {
	if gui {
		label := "CAS 认证"
		if ch.Kind == "oauth2" && ch.Message != "" {
			label = ch.Message
		}
		fmt.Fprintln(out, "请核对独立浏览器窗口中的登录站点，完成 "+label+" 后将自动继续。关闭窗口可改用手动回调。")
		callback, err := ch.OpenCAS(ctx)
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if err == nil && callback != "" {
			return callback, nil
		}
		fmt.Fprintln(out, "未收到自动回调，请改用手动登录（自动登录需要 Chrome、Edge 或 Chromium）。")
	}
	return "", nil
}

func terminalTopsecSSO(ch protocol.Challenge, gui bool, out io.Writer) (string, error) {
	if ch.WaitForQR == nil {
		return "", errors.New("缺少 TopSAP 单点登录状态查询")
	}
	if !gui || openBrowserFunc(ch.LoginURL) != nil {
		fmt.Fprintln(out, "请在浏览器中打开以下 TopSAP 登录链接，请勿分享。")
		fmt.Fprintln(out, ch.LoginURL)
	}
	fmt.Fprintln(out, "请在浏览器中完成单点登录，认证后将自动继续。按 Ctrl+C 取消。")
	if err := ch.WaitForQR(func() {}); err != nil {
		return "", err
	}
	return "确认", nil
}
