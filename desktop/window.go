package main

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/nsgo-dev/nsgo/base"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"

	"uneasyconnect/internal/client"
	"uneasyconnect/internal/config"
)

func box(class string, nodes ...core.Node) core.View { return core.View{Class: class, Children: nodes} }

func text(s, class string) core.Text { return core.Text{Content: s, Class: class} }

func textColor(color func() core.Color) func() core.Style {
	return func() core.Style { return core.Style{Color: color()} }
}

func fillColor(color func() core.Color) func() core.Style {
	return func() core.Style { return core.Style{Background: color()} }
}

func tintedIcon(svg func() *core.SVG, size core.Points, tint func() core.Color) core.Icon {
	return core.Icon{SVG: svg(), Style: core.Style{Width: core.Pt(size), Height: core.Pt(size)}, StyleFunc: textColor(tint)}
}

func styledText(content string, size core.Points, weight core.FontWeight, tint func() core.Color) core.Text {
	return core.Text{Content: content, Style: core.Style{FontSize: size, FontWeight: weight}, StyleFunc: textColor(tint)}
}

func button(label string, primary bool, disabled func() bool, click func()) core.Node {
	variant := ui.ButtonSecondary
	if primary {
		variant = ui.ButtonPrimary
	}
	return ui.Button{Text: label, Variant: variant, Disabled: disabled, OnPress: click}
}

func section(rows ...core.Node) ui.FormSection { return ui.FormSection{Children: rows} }

func (c *controller) changed() {
	c.editorRevision++
	c.dirty = true
	c.draftSummary.Set(summarizeProfile(c.file))
	c.setNotice(noticeWarn, "有未保存的修改")
}

const fieldWidth core.Points = 340

func inputControl(cx *core.Scope, in base.Input, width core.Length, disabled func() bool, trailing core.Node) core.View {
	colors := ui.ColorsOf(cx)
	focused := core.NewSignal(cx, false)
	secret := in.Masked
	in.Disabled = disabled
	in.NoAutoCorrect = true
	in.OnFocus = func() { focused.Set(true) }
	in.OnBlur = func() { focused.Set(false) }
	pad := core.Symmetric(0, 10)
	if secret {
		pad = core.Edges{Left: 10, Right: 4}
	}
	in.Style = core.Style{
		FlexGrow: 1, FlexShrink: core.Shrink(1), FlexBasis: core.Pt(0), MinWidth: core.Pt(0),
		Height: core.Pt(28), Padding: pad, FontSize: 13,
	}
	in.StyleFunc = func() core.Style {
		return core.Style{
			Color: colors.Text(), PlaceholderColor: colors.Faint(),
			SelectionColor: cx.Palette().Selection, CaretColor: colors.Accent(),
		}
	}
	var children []core.Node
	if secret {
		revealed := core.NewSignal(cx, false)
		draft := in.DefaultValue
		onChange := in.OnChange
		in.OnChange = func(s string) {
			draft = s
			if onChange != nil {
				onChange(s)
			}
		}
		children = append(children, core.Dynamic(func(*core.Scope) core.Node {
			cur := in
			cur.Masked = !revealed.Get()
			if cur.Value == nil {
				cur.DefaultValue = draft
			}
			return cur
		}))
		toggle := ui.Tooltip{
			TextFunc: func() string {
				if revealed.Get() {
					return "隐藏内容"
				}
				return "显示内容"
			},
			Trigger: base.Button{
				TestID: "切换" + in.Label + "可见",
				LabelFunc: func() string {
					if revealed.Get() {
						return "隐藏" + in.Label
					}
					return "显示" + in.Label
				},
				Disabled: disabled,
				OnPress: func(core.PressEvent) {
					if disabled != nil && disabled() {
						return
					}
					revealed.Set(!revealed.GetUntracked())
				},
				Style: core.Style{
					Width: core.Pt(24), Height: core.Pt(24), Margin: core.Edges{Right: 3},
					CornerRadius: 5, FlexShrink: core.NoShrink,
					AlignItems: core.AlignCenter, JustifyContent: core.JustifyCenter,
					Disabled: &core.Style{Opacity: core.Alpha(0.4)},
				},
				StyleFunc: func() core.Style {
					return core.Style{
						Hover:        &core.Style{Background: colors.Hover()},
						Active:       &core.Style{Background: colors.Pressed()},
						FocusVisible: ui.FocusRing(1),
					}
				},
				Children: []core.Node{core.Dynamic(func(*core.Scope) core.Node {
					if revealed.Get() {
						return tintedIcon(lucide.EyeOff, 13.5, colors.Muted)
					}
					return tintedIcon(lucide.Eye, 13.5, colors.Muted)
				})},
			},
		}
		children = append(children, toggle)
	} else {
		children = append(children, in)
	}
	if trailing != nil {
		children = append(children,
			core.View{
				Style:     core.Style{Width: core.Pt(1), Height: core.Pct(100), FlexShrink: core.NoShrink},
				StyleFunc: fillColor(colors.Line),
			},
			trailing)
	}
	return core.View{
		Style: core.Style{
			Width: width, Height: core.Pt(30), CornerRadius: ui.RadiusControl,
			BorderWidth: 1, Direction: core.Row, AlignItems: core.AlignCenter, Overflow: core.Hidden,
		},
		StyleFunc: func() core.Style {
			st := core.Style{Background: colors.Field(), BorderColor: colors.FieldBorder()}
			isDisabled := disabled != nil && disabled()
			if isDisabled {
				st.Opacity = core.Alpha(0.55)
			} else if focused.Get() {
				st.BorderColor = colors.Accent()
				st.Shadows = []core.BoxShadow{{Spread: 2, Color: ui.Alpha(colors.Accent(), 0.16)}}
			} else {
				st.Hover = &core.Style{BorderColor: ui.Mix(colors.FieldBorder(), colors.Text(), 0.25)}
			}
			return st
		},
		Children: children,
	}
}

func (c *controller) inputField(cx *core.Scope, label string, value *string, hint string, secret bool, disabled func() bool, trailing core.Node) ui.FormRow {
	in := base.Input{
		TestID: label, Label: label, DefaultValue: *value, Placeholder: hint, Masked: secret,
		OnChange: func(s string) { *value = s; c.changed() },
	}
	return ui.FormRow{Title: label, Control: inputControl(cx, in, core.Pt(fieldWidth), disabled, trailing)}
}

func filePickerStart(current, profilePath, defaultDir string) string {
	isDir := func(dir string) bool {
		info, err := os.Stat(dir)
		return err == nil && info.IsDir()
	}
	expand := func(p string) string {
		if p == "~" || strings.HasPrefix(p, "~/") {
			if home, err := os.UserHomeDir(); err == nil {
				return filepath.Join(home, strings.TrimPrefix(p, "~"))
			}
		}
		return p
	}
	if p := strings.TrimSpace(current); p != "" {
		p = expand(p)
		if !filepath.IsAbs(p) && profilePath != "" {
			p = filepath.Join(filepath.Dir(profilePath), p)
		}
		if dir := filepath.Dir(p); isDir(dir) {
			return dir
		}
	}
	if defaultDir != "" {
		if dir := expand(defaultDir); isDir(dir) {
			return dir
		}
	}
	if profilePath != "" {
		if dir := filepath.Dir(profilePath); isDir(dir) {
			return dir
		}
	}
	return ""
}

func inputAddonButton(cx *core.Scope, label, testID, tip string, disabled func() bool, onPress func(), content core.Node) core.Node {
	colors := ui.ColorsOf(cx)
	btn := base.Button{
		Label: label, TestID: testID, Disabled: disabled,
		OnPress: func(core.PressEvent) {
			if disabled != nil && disabled() {
				return
			}
			onPress()
		},
		Style: core.Style{
			Width: core.Pt(32), Height: core.Pct(100), FlexShrink: core.NoShrink,
			AlignItems: core.AlignCenter, JustifyContent: core.JustifyCenter,
			Disabled: &core.Style{Opacity: core.Alpha(0.4)},
		},
		StyleFunc: func() core.Style {
			return core.Style{
				Hover:        &core.Style{Background: colors.Hover()},
				Active:       &core.Style{Background: colors.Pressed()},
				FocusVisible: ui.FocusRing(2),
			}
		},
		Children: []core.Node{content},
	}
	if tip != "" {
		return ui.Tooltip{
			Text:    tip,
			Style:   core.Style{Height: core.Pct(100), FlexShrink: core.NoShrink},
			Trigger: btn,
		}
	}
	return btn
}

func disclosureRow(cx *core.Scope, title string, open *core.Signal[bool]) core.Node {
	colors := ui.ColorsOf(cx)
	chevron := core.View{
		Style: core.Style{
			FlexShrink: core.NoShrink,
			Transition: core.Transition{Duration: 150 * time.Millisecond, Easing: core.EaseOut, Properties: core.TransitionTransform},
		},
		StyleFunc: func() core.Style {
			if open.Get() {
				return core.Style{Transform: core.Transform{Rotate: 90}}
			}
			return core.Style{}
		},
		Children: []core.Node{tintedIcon(lucide.ChevronRight, 14, colors.Muted)},
	}
	return base.Button{
		Label: title, Expanded: open.Get,
		OnPress: func(core.PressEvent) { open.Set(!open.GetUntracked()) },
		Style: core.Style{
			Width: core.Pct(100), Height: core.Pt(40), Direction: core.Row,
			AlignItems: core.AlignCenter, Gap: 4, Padding: core.Symmetric(0, 12),
		},
		StyleFunc: func() core.Style {
			return core.Style{
				Color:        colors.Text(),
				Hover:        &core.Style{Background: colors.Hover()},
				Active:       &core.Style{Background: colors.Pressed()},
				FocusVisible: ui.FocusRing(2),
			}
		},
		Children: []core.Node{
			core.Text{Content: title, Style: ui.TypeBody},
			chevron,
		},
	}
}

func (c *controller) fileButton(cx *core.Scope, label, title, defaultDir string, current func() string, disabled func() bool, onPick func(string)) core.Node {
	colors := ui.ColorsOf(cx)
	return inputAddonButton(cx, "选择"+label, "选择"+label, "选择文件", disabled, func() {
		profilePath, revision := c.path, c.editorRevision
		tab, refresh := c.tab.GetUntracked(), c.refresh.GetUntracked()
		opts := core.PickFilesOptions{
			Title:  title,
			Button: "选择",
			Start:  filePickerStart(current(), profilePath, defaultDir),
		}
		cx.PickFiles(opts, func(files []core.File, err error) {
			if c.path != profilePath || c.editorRevision != revision || c.overview.GetUntracked() || c.tab.GetUntracked() != tab {
				return
			}
			// A refresh can replace the form without changing its draft. Ignore
			// callbacks for fields that were simply closed or became read-only.
			if (cx.Disposed() && c.refresh.GetUntracked() == refresh) || (disabled != nil && disabled()) {
				return
			}
			if err != nil {
				c.setNotice(noticeError, err.Error())
				return
			}
			if len(files) == 0 {
				return
			}
			onPick(files[0].Path)
		})
	}, tintedIcon(lucide.FolderOpen, 14, colors.Muted))
}

func (c *controller) fileField(cx *core.Scope, label, title, defaultDir string, value *string, hint string, disabled func() bool) ui.FormRow {
	val := core.NewSignal(cx, *value)
	set := func(s string) {
		*value = s
		c.changed()
		if cx.Disposed() {
			// Another profile may have finished deleting while the picker was open.
			c.redraw()
		} else {
			val.Set(s)
		}
	}
	picker := c.fileButton(cx, label, title, defaultDir, func() string { return *value }, disabled, set)
	in := base.Input{
		TestID: label, Label: label, Value: val.Get, Placeholder: hint,
		OnChange: set,
	}
	return ui.FormRow{Title: label, Control: inputControl(cx, in, core.Pt(fieldWidth), disabled, picker)}
}

func (c *controller) yamlFileField(cx *core.Scope, key, label, title, defaultDir string, value *string, hint string) ui.FormRow {
	if c.external(key) {
		return yamlRow(label)
	}
	return c.fileField(cx, label, title, defaultDir, value, hint, c.locked)
}

func (c *controller) field(cx *core.Scope, label string, value *string, hint string, secret bool) ui.FormRow {
	return c.inputField(cx, label, value, hint, secret, c.locked, nil)
}

func choiceRow(title string, get func() string, set func(string), disabled func() bool, options ...string) core.Node {
	tabs := ui.Tabs[string]{Label: title, Value: get, OnChange: set}
	for i := 0; i < len(options); i += 2 {
		tabs.Options = append(tabs.Options, ui.Option[string]{Value: options[i], Label: options[i+1], Disabled: disabled})
	}
	return ui.FormRow{Title: title, Control: tabs}
}

func (c *controller) choices(title string, current *string, options ...string) core.Node {
	return choiceRow(title, func() string { return *current }, func(value string) {
		if current == &c.file.VPN.Protocol {
			c.switchProtocol(value)
		} else {
			*current = value
		}
		if c.file.VPN.Protocol != "ssh" && c.file.Path == "" && c.rulesDraft.dnsFollowsMode {
			n := &c.file.Network
			switch current {
			case &n.DNS.Mode:
				c.rulesDraft.dnsFollowsMode = false
			case &n.Mode, &c.file.VPN.Protocol:
				n.DNS.Mode = defaultDNSMode(n.Mode)
			}
		}
		c.changed()
		c.redraw()
	}, c.locked, options...)
}

func gatewayHint(message string) core.Node {
	return box("px-3 py-2", text(message, "text-xs text-text-muted"))
}

type loginGroup struct {
	label   string
	methods []string
}

var topsecLoginGroups = []loginGroup{
	{"账号", []string{"password", "账号密码", "sms", "短信登录"}},
	{"证书", []string{"cert", "文件证书", "twofactor", "证书加密码"}},
	{"扫码", []string{"qrcode", "手机 TopSAP", "qywechat", "企业微信", "dingtalk", "钉钉"}},
	{"浏览器", []string{"oauth2", "单点登录"}},
}

var aTrustLoginGroups = []loginGroup{
	{"常规", []string{"password", "账号密码", "sms", "手机号短信", "cert", "证书", "qrcode", "扫码"}},
	{"浏览器登录", []string{"cas", "CAS", "oauth2", "OAuth2", "https_oauth2", "HTTPS OAuth2"}},
	{"第三方登录", []string{"dingtalk", "钉钉", "govDingtalk", "浙政钉", "qywechat", "企业微信", "feishu", "飞书"}},
	{"官方客户端", []string{"one_key", "一键登录", "portal", "浏览器交接"}},
}

func (c *controller) gateway(cx *core.Scope) []ui.FormSection {
	v := &c.file.VPN
	protocol := c.choices("VPN 类型", &v.Protocol, "easyconnect", "EasyConnect", "atrust", "aTrust", "topsec", "TopSAP", "ssh", "SSH 隧道")
	if c.external("vpn.protocol") {
		protocol = yamlRow("VPN 类型")
	}
	if v.Protocol == "ssh" {
		return []ui.FormSection{
			{Title: "SSH 服务器", Children: []core.Node{protocol, c.sshHost(cx)}},
			{Title: "SSH 认证", Children: c.sshFields(cx)},
			{Title: "连接策略", Children: []core.Node{c.reconnectRow(cx)}},
		}
	}
	spaCode := core.NewSignal(cx, "")
	var address core.Node
	if v.Protocol == "atrust" && !c.external("vpn.server", "vpn.atrust.spa_code") {
		in := base.Input{TestID: "VPN 服务器地址", Label: "VPN 服务器地址", DefaultValue: v.Server, Placeholder: "https://vpn.example.com",
			OnChange: func(next string) {
				c.drafts.switchSPAGateway(v.ATrust, v.Server, next)
				v.Server = next
				spaCode.Set(v.ATrust.SPACode)
				c.changed()
			},
		}
		address = ui.FormRow{Title: "VPN 服务器地址", Control: inputControl(cx, in, core.Pt(fieldWidth), c.locked, nil)}
	} else {
		address = c.yamlField(cx, "vpn.server", "VPN 服务器地址", &v.Server, "https://vpn.example.com")
	}
	gatewayGroup := ui.FormSection{Title: "VPN 服务器与协议", Children: []core.Node{protocol, address}}

	authGroup := ui.FormSection{Title: "身份认证"}
	if v.Protocol == "easyconnect" {
		if v.EasyConnect == nil {
			v.EasyConnect = &client.EasyConnectOptions{}
		}
		if c.external("vpn.easyconnect.login_method") {
			authGroup.Children = append(authGroup.Children, yamlRow("登录方式"))
		} else {
			method := v.EasyConnect.LoginMethod
			if method == "" {
				method = "password"
			}
			authGroup.Children = append(authGroup.Children, choiceRow("登录方式", func() string { return method }, func(next string) {
				c.switchEasyConnectMethod(next)
				c.changed()
				c.redraw()
			}, c.locked, "password", "账号密码", "cert", "客户端证书"))
		}
	}
	if v.Protocol == "atrust" || v.Protocol == "topsec" {
		var method string
		groups, change := aTrustLoginGroups, c.switchMethod
		if v.Protocol == "topsec" {
			if v.Topsec == nil {
				v.Topsec = &client.TopsecOptions{}
			}
			method, groups, change = v.Topsec.LoginMethod, topsecLoginGroups, c.switchTopsecMethod
		} else {
			if v.ATrust == nil {
				v.ATrust = &client.ATrustOptions{}
			}
			method = v.ATrust.LoginMethod
		}
		if method == "" {
			method = "password"
		}
		setMethod := func(next string) {
			if next == method {
				return
			}
			change(method, next)
			c.changed()
			c.redraw()
		}
		// A category's value is its default login method. Derive the active
		// category from the profile so both rows always reflect the same choice.
		var categories, methods []string
		var category string
		for _, group := range groups {
			categories = append(categories, group.methods[0], group.label)
			for i := 0; i < len(group.methods); i += 2 {
				if group.methods[i] == method {
					category, methods = group.methods[0], group.methods
					break
				}
			}
		}
		if c.external("vpn." + v.Protocol + ".login_method") {
			authGroup.Children = append(authGroup.Children, yamlRow("登录方式"))
		} else {
			authGroup.Children = append(authGroup.Children,
				choiceRow("登录类别", func() string { return category }, setMethod, c.locked, categories...),
				choiceRow("登录方式", func() string { return method }, setMethod, c.locked, methods...))
		}
	}
	switch {
	case v.Protocol == "topsec" && v.Topsec.LoginMethod == "sms":
		authGroup.Children = append(authGroup.Children, c.sourceField(cx, "vpn.username", "用户名或手机号", &v.Username, "接收短信的账号", false))
	case v.Protocol == "topsec" && v.Topsec.UsesCertificate():
		if v.Topsec.LoginMethod == "twofactor" {
			authGroup.Children = append(authGroup.Children,
				c.sourceField(cx, "vpn.username", "用户名", &v.Username, "VPN 服务器从证书识别时可留空", false),
				c.sourceField(cx, "vpn.password", "密码", &v.Password, "VPN 登录密码", true))
		}
		authGroup.Children = append(authGroup.Children, gatewayHint("请在高级设置中选择文件证书。需要解锁时，连接过程中会提示输入证书密码或软件 PIN。"))
	case v.Protocol == "topsec" && v.Topsec.LoginMethod == "qrcode":
		authGroup.Children = append(authGroup.Children, gatewayHint("请用手机 TopSAP 扫描连接时显示的二维码并确认登录。"))
	case v.Protocol == "topsec" && v.Topsec.LoginMethod == "oauth2":
		authGroup.Children = append(authGroup.Children, gatewayHint("连接时打开 VPN 服务器登录页，在浏览器完成认证后将自动继续。"))
	case v.Protocol == "topsec" && !v.Topsec.PasswordLogin():
		authGroup.Children = append(authGroup.Children, gatewayHint("连接时在独立浏览器窗口扫码。确认登录后将自动继续，也可手动粘贴 VPN 服务器回调地址。"))
	case v.Protocol == "atrust" && v.ATrust.LoginMethod == "sms":
		authGroup.Children = append(authGroup.Children, c.yamlField(cx, "vpn.username", "手机号", &v.Username, "手机号或区号-手机号"))
	case v.Protocol == "atrust" && v.ATrust.LoginMethod == "qrcode":
		authGroup.Children = append(authGroup.Children, gatewayHint("用手机扫码并确认，客户端会自动继续登录。"))
	case c.easyConnectCert():
		authGroup.Children = append(authGroup.Children, gatewayHint("请在高级设置中选择 PEM 证书和私钥，或选择 P12/PFX 文件。"))
	case v.Protocol == "atrust" && v.ATrust.LoginMethod == "cert":
		authGroup.Children = append(authGroup.Children, gatewayHint("请在高级设置中填写证书及私钥路径。"))
	case v.Protocol == "atrust" && (v.ATrust.LoginMethod == "one_key" || v.ATrust.LoginMethod == "portal"):
		authGroup.Children = append(authGroup.Children, gatewayHint("需要本机官方客户端使用同一 VPN 服务器。确认后通过本机服务交接登录状态。"))
	case v.Protocol == "atrust" && v.ATrust.ScanLogin():
		authGroup.Children = append(authGroup.Children, gatewayHint("连接时在本机浏览器扫码，确认后自动继续。自定义登录页按提示粘贴回调地址。"))
	case v.Protocol == "atrust" && v.ATrust.LoginMethod == "cas":
		authGroup.Children = append(authGroup.Children, gatewayHint("连接时会打开独立浏览器窗口，认证后自动继续。也可改用手动回调。"))
	case v.Protocol == "atrust" && v.ATrust.BrowserLogin():
		authGroup.Children = append(authGroup.Children, gatewayHint("连接时在浏览器完成认证，再粘贴 VPN 服务器回调地址。"))
	default:
		authGroup.Children = append(authGroup.Children,
			c.sourceField(cx, "vpn.username", "用户名", &v.Username, "VPN 账号", false),
			c.sourceField(cx, "vpn.password", "密码", &v.Password, "输入密码", true))
	}
	if v.Topsec.PasswordLogin() {
		authGroup.Children = append(authGroup.Children, c.totpField(cx))
	}
	switch v.Protocol {
	case "atrust":
		if !c.handoff() {
			authGroup.Children = append(authGroup.Children, c.yamlField(cx, "vpn.atrust.auth_domain", "认证域", &v.ATrust.AuthDomain, "留空自动获取，多域时登录选择"))
		}
		at := v.ATrust
		spaCode.Set(at.SPACode)
		enabled := core.NewSignal(cx, at.SPAEnabled)
		if c.external("vpn.atrust.spa_enabled") {
			authGroup.Children = append(authGroup.Children, yamlRow("启用 SPA"))
		} else {
			authGroup.Children = append(authGroup.Children, ui.FormRow{Title: "启用 SPA", Detail: "使用当前 VPN 服务器地址进行安全激活。", Control: ui.Switch{
				Label: "启用 SPA", TestID: "启用 SPA", Checked: enabled.Get, Disabled: c.locked,
				OnChange: func(on bool) { at.SPAEnabled = on; enabled.Set(on); c.changed() },
			}})
		}
		authGroup.Children = append(authGroup.Children, core.Show{When: func() bool { return enabled.Get() || c.external("vpn.atrust.spa_enabled") }, Then: func(cx *core.Scope) core.Node {
			if c.external("vpn.atrust.spa_code") {
				return yamlRow("SPA 安全码")
			}
			in := base.Input{TestID: "SPA 安全码", Label: "SPA 安全码", Value: spaCode.Get, Masked: true, Placeholder: "留空时在检测或连接时输入",
				OnChange: func(code string) { at.SPACode = code; spaCode.Set(code); c.changed() },
			}
			return ui.FormRow{Title: "SPA 安全码", Control: inputControl(cx, in, core.Pt(fieldWidth), c.locked, nil)}
		}})
		authGroup.Children = append(authGroup.Children, c.yamlField(cx, "vpn.atrust.device_id", "设备 ID", &v.ATrust.DeviceID, "留空自动生成并复用"))
	case "topsec":
		authGroup.Children = append(authGroup.Children, c.yamlField(cx, "vpn.topsec.device_id", "设备 ID", &v.Topsec.DeviceID, "留空自动生成并复用"))
	}

	policyGroup := ui.FormSection{Title: "连接策略与安全"}
	switch {
	case v.Protocol == "atrust" && v.ATrust.LoginMethod == "sms":
		policyGroup.Children = append(policyGroup.Children, gatewayHint("手机号登录需要手动输入短信验证码，断线后请手动连接。"))
	case !v.Topsec.PasswordLogin(), c.easyConnectCert(), v.Protocol == "atrust" && (v.ATrust.BrowserLogin() || v.ATrust.LoginMethod == "cert" || v.ATrust.LoginMethod == "qrcode"):
		policyGroup.Children = append(policyGroup.Children, gatewayHint("断线后请手动重新连接。"))
	default:
		policyGroup.Children = append(policyGroup.Children, c.reconnectRow(cx))
	}

	policyGroup.Children = append(policyGroup.Children,
		disclosureRow(cx, "高级设置", c.advanced),
		core.Show{When: c.advanced.Get, Then: func(cx *core.Scope) core.Node {
			return core.Group(c.gatewayAdvanced(cx))
		}})
	sections := []ui.FormSection{gatewayGroup, authGroup, policyGroup}
	if v.Protocol == "atrust" || v.Protocol == "topsec" {
		sections = append(sections, section(c.localDataRow()))
	}
	return sections
}

func (c *controller) gatewayAdvanced(cx *core.Scope) []core.Node {
	v := &c.file.VPN
	form := section()
	tls := &c.file.Connection.TLS
	ignored := core.NewSignal(cx, !c.external("connection.tls.verify") && !c.verificationRequired() && tls.Verify != nil && !*tls.Verify)
	ignoreErrors := ignored.Get
	pins := c.list("VPN 服务器证书指纹")
	pins.disabled = func() bool { return c.locked() || ignoreErrors() }
	pins.onEdit = func() {
		tls.Fingerprint = strings.Join(splitList(strings.Join(c.rulesDraft.pins, ",")), ",")
		c.pinChanged.Set(c.pinChanged.GetUntracked() + 1)
	}
	pinned := func() bool {
		c.pinChanged.Get()
		return tls.Fingerprint != "" || c.external("connection.tls.fingerprint")
	}
	caDisabled := func() bool { return c.locked() || ignoreErrors() || pinned() }
	ca := c.fileField(cx, "CA 证书路径", "选择 CA 证书", "", &tls.CA, "可选，PEM 文件", caDisabled)
	warning := func() string {
		if c.verificationRequired() {
			return "当前登录方式必须验证 VPN 服务器身份。"
		}
		if ignoreErrors() && c.suspendedFingerprint != "" {
			return "开启后无法验证 VPN 服务器身份，保存配置将移除已填指纹。"
		}
		return "开启后无法验证 VPN 服务器身份，建议优先配置 CA 证书。"
	}
	if c.external("connection.tls.verify") {
		form.Children = append(form.Children, yamlRow("VPN 服务器证书验证"))
	} else {
		form.Children = append(form.Children,
			ui.FormRow{Title: "忽略 VPN 服务器证书错误", DetailFunc: warning, Control: ui.Switch{
				Label: "忽略 VPN 服务器证书错误", TestID: "忽略 VPN 服务器证书错误", Disabled: func() bool { return c.locked() || c.verificationRequired() || c.external("connection.tls.fingerprint") },
				Checked: ignoreErrors,
				OnChange: func(ignore bool) {
					// A profile cannot enable both modes. Keep the draft until the editor changes profiles.
					if ignore {
						c.suspendedFingerprint, tls.Fingerprint = tls.Fingerprint, ""
					} else {
						tls.Fingerprint, c.suspendedFingerprint = c.suspendedFingerprint, ""
					}
					verify := !ignore
					tls.Verify = &verify
					ignored.Set(ignore)
					c.changed()
				},
			}},
		)
	}
	if c.external("connection.tls.fingerprint") {
		form.Children = append(form.Children, yamlRow("VPN 服务器证书指纹"))
	} else {
		pins.rows(&form, "SHA-256 指纹，64 位十六进制字符", &c.rulesDraft.pins, true)
		form.Children = append(form.Children, gatewayHint("填写后仅核对证书指纹，跳过 CA、有效期和域名检查。请通过可信渠道确认指纹。"))
	}
	if c.external("connection.tls.ca") {
		form.Children = append(form.Children, yamlRow("CA 证书路径"))
	} else {
		form.Children = append(form.Children, ca)
	}
	if v.ATrust != nil {
		if _, ok := c.file.Sources["vpn.atrust.tunnel_fingerprints"]; ok {
			form.Children = append(form.Children, yamlRow("隧道指纹"))
		}
		for _, address := range slices.Sorted(maps.Keys(v.ATrust.TunnelFingerprints)) {
			values := splitList(v.ATrust.TunnelFingerprints[address])
			title := "隧道指纹 · " + address
			if c.external("vpn.atrust.tunnel_fingerprints." + address) {
				form.Children = append(form.Children, yamlRow(title))
				continue
			}
			form.Children = append(form.Children, ui.FormRow{Title: title})
			for i, pin := range values {
				remove := func() {
					remain := slices.Delete(values, i, i+1)
					if len(remain) == 0 {
						delete(v.ATrust.TunnelFingerprints, address)
					} else {
						v.ATrust.TunnelFingerprints[address] = strings.Join(remain, ", ")
					}
					c.changed()
					c.redraw()
				}
				form.Children = append(form.Children, box("px-3 py-2 flex-row items-center gap-2", core.Text{Content: pin, Selectable: core.SelectableOn, Class: "flex-1 font-mono text-xs"}, ui.Button{Label: "移除" + title, Icon: lucide.Minus, Variant: ui.ButtonGhost, Disabled: c.locked, OnPress: remove}))
			}
		}
		if c.external("vpn.atrust.captcha_type") {
			form.Children = append(form.Children, yamlRow("图片验证码"))
		} else {
			captcha := &v.ATrust.CaptchaType
			form.Children = append(form.Children, choiceRow("图片验证码", func() string {
				if *captcha == "" {
					return "auto"
				}
				return *captcha
			}, func(mode string) { *captcha = mode; c.changed(); c.redraw() }, c.locked, "auto", "自动", "text", "字符", "click", "点选"))
		}
		cert := &v.ATrust.Certificate
		form.Children = append(form.Children,
			c.yamlFileField(cx, "vpn.atrust.client_certificate.cert", "客户端证书", "选择客户端证书", "", &cert.Cert, "PEM 文件"),
			c.yamlFileField(cx, "vpn.atrust.client_certificate.key", "证书私钥", "选择证书私钥", "", &cert.Key, "与证书同时填写"))
	}
	if v.Topsec.UsesCertificate() {
		cert := &v.Topsec.Certificate
		form.Children = append(form.Children,
			c.yamlFileField(cx, "vpn.topsec.client_certificate.cert", "客户端证书", "选择客户端证书", "", &cert.Cert, "RSA 或 SM2，PEM、P12 或 PFX 文件"),
			c.yamlFileField(cx, "vpn.topsec.client_certificate.key", "证书私钥", "选择证书私钥", "", &cert.Key, "使用 P12/PFX 时留空"))
	}
	if v.EasyConnect != nil {
		ec := v.EasyConnect
		cert := &ec.Certificate
		form.Children = append(form.Children,
			c.yamlFileField(cx, "vpn.easyconnect.client_certificate.cert", "客户端证书", "选择客户端证书", "", &cert.Cert, "PEM、P12 或 PFX 文件"),
			c.yamlFileField(cx, "vpn.easyconnect.client_certificate.key", "证书私钥", "选择证书私钥", "", &cert.Key, "使用 P12/PFX 时留空"))
		manual := core.NewSignal(cx, ec.HID != nil)
		form.Children = append(form.Children, ui.FormRow{Title: "手动指定硬件特征码", Detail: "默认自动采集本机设备信息。", Control: ui.Switch{
			Label: "手动指定硬件特征码", TestID: "手动指定硬件特征码", Disabled: func() bool { return c.locked() || c.external("vpn.easyconnect.hid") }, Checked: manual.Get,
			OnChange: func(on bool) {
				if on {
					ec.HID = &client.EasyConnectHIDOptions{}
				} else {
					ec.HID = nil
				}
				manual.Set(on)
				c.changed()
			},
		}}, core.Show{When: manual.Get, Then: func(cx *core.Scope) core.Node {
			hid := ec.HID
			return core.Group{
				c.yamlField(cx, "vpn.easyconnect.hid.id", "硬件特征码", &hid.ID, "1 至 5 组 32 位十六进制字符，连续填写"),
				c.yamlField(cx, "vpn.easyconnect.hid.mac", "MAC 地址", &hid.MAC, "可选，如 02:00:00:00:00:01"),
				c.yamlField(cx, "vpn.easyconnect.hid.hostname", "主机名", &hid.HostName, "可选，填写原文"),
			}
		}})
	}
	return form.Children
}

func (c *editorState) ensureSocksListen() bool {
	n := &c.file.Network
	if n.Mode != "socks" || n.SocksListen != "" || c.external("network.socks_listen") {
		return false
	}
	n.SocksListen = "127.0.0.1:1081"
	return true
}

func (c *controller) reconnectRow(cx *core.Scope) core.Node {
	if c.external("connection.reconnect") {
		return yamlRow("断线后自动重连")
	}
	conn := &c.file.Connection
	reconnect := core.NewSignal(cx, conn.Reconnect == nil || *conn.Reconnect)
	return ui.FormRow{Title: "断线后自动重连", Control: ui.Switch{
		Label: "自动重连", TestID: "自动重连", Disabled: c.locked, Checked: reconnect.Get,
		OnChange: func(on bool) { conn.Reconnect = &on; reconnect.Set(on); c.changed() },
	}}
}

func protocolAccessHint(protocol, mode string) core.Node {
	if protocol == "ssh" {
		if mode == "tun" {
			return gatewayHint("仅转发 TCP，接管的地址不支持 UDP 和 Ping。需要管理员授权。")
		}
		return gatewayHint("仅转发 TCP。请在应用中启用代理端域名解析。")
	}
	return accessModeHint(mode)
}

func accessModeHint(mode string) core.Node {
	switch mode {
	case "tun":
		return gatewayHint("应用无需设置代理，系统按分流规则将流量转给 VPN。需要管理员授权。")
	case "unified_socks":
		return gatewayHint("多个VPN共用一个端口，根据分流规则，自动分发流量。仅支持TCP。")
	case "socks":
		return gatewayHint("每个VPN单独监听一个端口。支持TCP和UDP。")
	default:
		return gatewayHint("仅保持网页应用会话，不创建隧道。浏览器可能需要单独登录。")
	}
}

func accessModes(unified bool) []string {
	modes := []string{"tun", modeName("tun")}
	if unified {
		modes = append(modes, "unified_socks", modeName("unified_socks"))
	}
	return append(modes, "socks", modeName("socks"))
}

func (c *controller) editor(cx *core.Scope) []ui.FormSection {
	n := &c.file.Network
	switch c.tab.Get() {
	case "本机接入":
		modes := accessModes(c.canSelectUnified())
		if c.file.VPN.Protocol == "atrust" {
			modes = append(modes, "web", "网页应用")
		}
		if c.external("network.mode") {
			return []ui.FormSection{{Title: "本机流量接入", Children: []core.Node{yamlRow("接入模式")}}}
		}
		form := ui.FormSection{Title: "本机流量接入", Children: []core.Node{c.choices("接入模式", &n.Mode, modes...), protocolAccessHint(c.file.VPN.Protocol, n.Mode)}}
		if n.Mode == "web" {
			return []ui.FormSection{form}
		}
		if n.Mode == "socks" {
			if c.ensureSocksListen() {
				c.draftSummary.Set(summarizeProfile(c.file))
			}
			form.Children = append(form.Children, c.yamlField(cx, "network.socks_listen", "本地监听地址", &n.SocksListen, "127.0.0.1:1081"))
			form.Footer = "端口填 0 可自动分配，例如 127.0.0.1:0。"
			if !c.canSelectUnified() {
				form.Footer += " " + config.UnifiedRequirement + "。"
			}
		} else if n.Mode == "unified_socks" {
			g, err := client.LoadGatewaySettings(c.manager.GatewaySettingsPath)
			address := "socks5h://" + g.Listen
			controls := box("flex-row items-center gap-2")
			if err != nil {
				address = err.Error()
			} else {
				controls.Children = append(controls.Children, copyLinkButton(cx, "复制", address))
			}
			controls.Children = append(controls.Children, button(gatewayDialog, false, nil, func() { c.dialog.Set(gatewayDialog) }))
			form.Children = append(form.Children,
				ui.FormRow{Title: "代理地址", Detail: address, Control: controls})
			form.Footer = "请在应用中启用代理端域名解析。多个 VPN 同时匹配时，在「网络设置 → 冲突规则」中选择连接。"
		} else {
			form.Children = append(form.Children, ui.FormRow{Title: "路由冲突", Detail: "多个 VPN 共用一张虚拟网卡。地址或域名冲突时，可指定连接。", Control: button(gatewayDialog, false, nil, func() { c.dialog.Set(gatewayDialog) })})
			form.Footer = "连接时按系统提示临时授权。最后一个 TUN 连接断开后，辅助进程自动退出。"
		}
		if (n.Mode == "socks" || n.Mode == "unified_socks") && c.canSelectUnified() &&
			c.external("vpn.protocol", "vpn."+c.file.VPN.Protocol+".login_method") {
			form.Footer += " 连接时会根据实际协议和登录方式检查是否支持 SOCKS5共享端口。"
		}
		return []ui.FormSection{form}
	case "分流规则", "域名解析":
		if n.Mode == "web" {
			return []ui.FormSection{section(gatewayHint("网页应用使用浏览器的网络与 DNS 设置。"))}
		}
		return c.rules()
	case "连接方式":
		return []ui.FormSection{c.outbound(cx)}
	}
	return c.gateway(cx)
}

func protocolName(protocol string) string {
	return map[string]string{"easyconnect": "EasyConnect", "atrust": "aTrust", "topsec": "TopSAP", "ssh": "SSH 隧道"}[protocol]
}

func (c *controller) flow(cx *core.Scope) core.Node {
	colors, tints := ui.ColorsOf(cx), ui.TintsOf(cx)
	n := &c.file.Network
	mode, rules, summary := modeName(n.Mode), "域名解析", "DNS 与映射"
	if mode == "" {
		mode = modeName("socks")
	}
	if n.Mode == "tun" || n.Mode == "unified_socks" || c.file.VPN.Protocol == "ssh" {
		rules, summary = "分流规则", "VPN 服务器下发"
		if n.Routes.Mode == "global" || c.file.VPN.Protocol == "ssh" && n.Routes.Mode == "" {
			summary = "全局代理"
		} else if n.Routes.Mode == "manual" {
			summary = "自定义路由"
		}
	}
	protocol := protocolName(c.file.VPN.Protocol)
	out := "直连"
	if c.external("network.mode") {
		mode = "外部来源"
	}
	if c.external("vpn.protocol") {
		protocol = "外部来源"
	}
	if c.external("network.routes.mode") && (n.Mode == "tun" || n.Mode == "unified_socks") {
		summary = "外部来源"
	}
	if c.external("connection.transport", "connection.use_proxy") || c.external("connection.proxy_url") && c.proxy.mode != "socks5" {
		out = "外部来源"
	} else if c.proxy.mode == "socks5" {
		out = "SOCKS5"
	} else if c.proxy.mode == "ssh" {
		out = "SSH"
	}
	// Cohesive pipeline tray: all steps are solid cards connected by directional arrows.
	tray := core.View{
		Style: core.Style{
			Direction: core.Row, AlignItems: core.AlignCenter, Gap: 6,
			Padding: core.All(7), CornerRadius: 12, BorderCurve: core.BorderCurveContinuous, BorderWidth: 1,
		},
		StyleFunc: func() core.Style {
			return core.Style{Background: colors.Inset(), BorderColor: colors.Line()}
		},
	}
	for i, item := range []struct {
		name, detail string
		icon         func() *core.SVG
	}{
		{"本机接入", mode, lucide.Monitor},
		{rules, summary, lucide.Route},
		{"连接方式", out, lucide.Network},
		{"VPN 服务器", protocol, lucide.ShieldCheck},
	} {
		if i == 1 && n.Mode == "web" {
			continue
		}
		if len(tray.Children) > 0 {
			tray.Children = append(tray.Children, tintedIcon(lucide.ArrowRight, 14, colors.Faint))
		}
		step := item
		title := step.name
		if c.file.VPN.Protocol == "ssh" && title == "VPN 服务器" {
			title = "SSH 服务器"
		}
		selected := func() bool { return c.tab.Get() == step.name }
		iconBg := colors.Inset
		iconFg := colors.Muted
		titleFg := colors.Text
		if selected() {
			iconBg = tints.Accent
			iconFg = colors.Accent
			titleFg = colors.Accent
		}
		tray.Children = append(tray.Children, base.Button{
			Label: title, Selected: selected, OnPress: func(core.PressEvent) { c.tab.Set(step.name) },
			Style: core.Style{
				FlexGrow: 1, FlexShrink: core.Shrink(1), FlexBasis: core.Pt(0), MinWidth: core.Pt(0),
				Direction: core.Row, AlignItems: core.AlignCenter, Gap: 10,
				Padding: core.Symmetric(9, 11), CornerRadius: 8, BorderCurve: core.BorderCurveContinuous,
				BorderWidth: 1,
			},
			StyleFunc: func() core.Style {
				if selected() {
					return core.Style{
						Background: ui.Mix(colors.Surface(), colors.Accent(), 0.05), BorderColor: colors.Accent(),
						OutlineWidth: 0.5, OutlineColor: colors.Accent(),
						Shadows:      []core.BoxShadow{{Offset: core.Point{Y: 2}, Blur: 8, Color: ui.Alpha(colors.Accent(), 0.14)}},
						FocusVisible: ui.FocusRing(2),
					}
				}
				return core.Style{
					Background: colors.Surface(), BorderColor: colors.Border(),
					Hover:        &core.Style{Background: ui.Mix(colors.Surface(), colors.Text(), 0.02), BorderColor: ui.Mix(colors.Border(), colors.Text(), 0.22)},
					Active:       &core.Style{Background: colors.Hover()},
					FocusVisible: ui.FocusRing(2),
				}
			},
			Children: []core.Node{
				core.View{
					Style: core.Style{
						Width: core.Pt(28), Height: core.Pt(28), CornerRadius: 7, FlexShrink: core.NoShrink,
						AlignItems: core.AlignCenter, JustifyContent: core.JustifyCenter,
					},
					StyleFunc: fillColor(iconBg),
					Children:  []core.Node{tintedIcon(step.icon, 15, iconFg)},
				},
				core.View{
					Style: core.Style{FlexGrow: 1, FlexShrink: core.Shrink(1), MinWidth: core.Pt(0), Gap: 1},
					Children: []core.Node{
						core.Text{Content: title, MaxLines: 1, Style: core.Style{FontSize: 13, FontWeight: ui.Semibold}, StyleFunc: textColor(titleFg)},
						core.Text{Content: step.detail, MaxLines: 1, Style: core.Style{FontSize: 11.5}, StyleFunc: textColor(colors.Muted)},
					},
				},
			},
		})
	}
	return tray
}

func cardShadow(cx *core.Scope) []core.BoxShadow {
	if cx.Dark() {
		return []core.BoxShadow{{Offset: core.Point{Y: 1}, Blur: 3, Color: core.RGBA(0x000000, 0.24)}}
	}
	return []core.BoxShadow{{Offset: core.Point{Y: 1}, Blur: 2, Color: core.RGBA(0x0f172a, 0.04)}}
}

func (c *controller) editorPane(cx *core.Scope) core.Node {
	c.refresh.Get()
	colors := ui.ColorsOf(cx)
	sections := c.editor(cx)
	nodes := make([]core.Node, 0, len(sections))
	for _, form := range sections {
		form.CardStyleFunc = func() core.Style {
			return core.Style{BorderWidth: 1, BorderColor: colors.Border(), Background: colors.Surface(), Shadows: cardShadow(cx)}
		}
		nodes = append(nodes, form)
	}
	return box("gap-4 pb-2", nodes...)
}

func (c *controller) lockedBanner(cx *core.Scope) core.Node {
	colors, tints := ui.ColorsOf(cx), ui.TintsOf(cx)
	ready := func() bool {
		c.changes.Get()
		s := c.sessions[c.path]
		return s != nil && s.state == "已连接"
	}
	tone := func() core.Color {
		if ready() {
			return colors.Up()
		}
		return colors.Warn()
	}
	return core.View{
		Style: core.Style{
			Direction: core.Row, AlignItems: core.AlignCenter, Gap: 8,
			Padding: core.Symmetric(7, 24), Borders: core.Edges{Bottom: 1}, FlexShrink: core.NoShrink,
		},
		StyleFunc: func() core.Style {
			bg := tints.Warn()
			if ready() {
				bg = tints.Up()
			}
			return core.Style{
				Background:  bg,
				BorderColor: ui.Mix(colors.Background(), tone(), 0.28),
			}
		},
		Children: []core.Node{
			tintedIcon(lucide.Lock, 14, tone),
			styledText("此配置正在运行中，编辑已锁定。如需修改参数，请先断开连接。", 12, ui.Medium, tone),
		},
	}
}

func (c *controller) noticeStatus(cx *core.Scope) core.Node {
	msg := c.notice.Get()
	if msg == "" {
		return nil
	}
	colors := ui.ColorsOf(cx)
	var leading core.Node
	fg := colors.Muted
	switch c.noticeTone {
	case noticeError:
		leading = tintedIcon(lucide.CircleAlert, 14, colors.Danger)
		fg = colors.Danger
	case noticeSuccess:
		leading = tintedIcon(lucide.CircleCheck, 14, colors.Up)
		fg = colors.Up
	case noticeWarn:
		if c.dirty && !c.locked() && msg == "有未保存的修改" {
			leading = core.View{
				Style:     core.Style{Width: core.Pt(7), Height: core.Pt(7), CornerRadius: ui.RadiusFull, FlexShrink: core.NoShrink},
				StyleFunc: fillColor(colors.Warn),
			}
		} else {
			leading = tintedIcon(lucide.CircleAlert, 14, colors.Warn)
			fg = colors.Warn
		}
	}
	row := core.View{
		Style: core.Style{FlexGrow: 1, FlexShrink: core.Shrink(1), MinWidth: core.Pt(0), Direction: core.Row, AlignItems: core.AlignCenter, Gap: 6},
	}
	if leading != nil {
		row.Children = append(row.Children, leading)
	}
	row.Children = append(row.Children, core.Text{
		Content:   msg,
		Class:     "flex-1 text-xs",
		MaxLines:  2,
		StyleFunc: textColor(fg),
	})
	return row
}

func (c *controller) window(cx *core.Scope) core.Node {
	colors := ui.ColorsOf(cx)
	cx.OnKeyWith("mod+s", core.KeyOptions{When: core.KeyAlways}, func() {
		if c.dialog.GetUntracked() == "" && !c.overview.GetUntracked() && c.path != "" && !c.locked() {
			c.save()
		}
	})
	cx.OnKeyWith("mod+n", core.KeyOptions{When: core.KeyAlways}, func() {
		if c.dialog.GetUntracked() == "" {
			c.leave(cx, func() { c.dialog.Set("新建配置") })
		}
	})
	// Keep the scroll view mounted while the current profile and tab stay selected.
	selected := core.NewMemo(cx, func() string { c.refresh.Get(); return c.path })
	isOverview := func() bool { return c.overview.Get() || selected.Get() == "" }
	summaries := c.profileSummaries(cx)
	windows := cx.Env().OS() == core.OSWindows
	hasCaptionButtons := func() bool { return windows && cx.Env().TitleBar().Right > 0 }
	var sidebarActions []core.Node
	var captionDivider core.Node
	if windows {
		sidebarActions = []core.Node{windowsSidebarBrand(cx)}
		captionDivider = core.Show{When: hasCaptionButtons, Then: func(*core.Scope) core.Node {
			return core.View{
				TestID:    "窗口按钮分隔线",
				Style:     core.Style{Position: core.Absolute, Right: core.Pt(0), Width: core.Pt(1), Height: core.Pt(18)},
				StyleFunc: fillColor(colors.Border),
			}
		}}
	}

	shell := ui.SidebarShell{
		Variant: ui.SidebarShellInset,
		ChromeStyle: func() core.Style {
			style := core.Style{Background: core.RGB(0xeef0f4)}
			if cx.Dark() {
				style.Background = core.RGB(0x18191c)
			}
			// Windows caption buttons stay at the window edge instead of
			// following SidebarShellInset's 5-point top margin.
			if hasCaptionButtons() {
				style.Margin.Top = -5
			}
			return style
		},
		DefaultWidth:   252,
		Fixed:          true,
		SidebarActions: sidebarActions,
		Sidebar:        c.sidebarContent(cx, summaries),
		SidebarFooter:  c.sidebarFooter(cx),
		Header: []core.Node{core.Dynamic(func(cx *core.Scope) core.Node {
			if isOverview() {
				return c.overviewHeader(cx)
			}
			return c.editorHeader(cx)
		})},
		Actions: []core.Node{core.View{
			Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter},
			StyleFunc: func() core.Style {
				right := core.Points(12)
				if isOverview() && !hasCaptionButtons() {
					right = 4
				}
				return core.Style{Padding: core.Edges{Right: right}}
			},
			Children: []core.Node{core.Dynamic(func(cx *core.Scope) core.Node {
				if isOverview() {
					return box("flex-row items-center gap-2", c.overviewActions(cx)...)
				}
				return c.editorActions(cx)
			}), captionDivider},
		}},
		Content: []core.Node{
			core.View{
				Style:     core.Style{Height: core.Pt(1), FlexShrink: core.NoShrink},
				StyleFunc: fillColor(colors.Line),
			},
			core.Dynamic(func(cx *core.Scope) core.Node {
				if isOverview() {
					c.refresh.Get()
					return c.overviewPane(cx, summaries())
				}
				return box("flex-1 min-h-0",
					core.Show{When: c.locked, Then: c.lockedBanner},
					box("flex-1 min-h-0 px-6 py-4 gap-4",
						core.Dynamic(func(cx *core.Scope) core.Node { c.tab.Get(); c.refresh.Get(); return c.flow(cx) }),
						core.Dynamic(func(*core.Scope) core.Node {
							c.tab.Get()
							return core.Scroll{TestID: "配置滚动区", Class: "flex-1", Children: []core.Node{core.Dynamic(c.editorPane)}}
						})),
					core.View{
						Style: core.Style{
							Height: core.Pt(48), Direction: core.Row, AlignItems: core.AlignCenter,
							Padding: core.Symmetric(0, 24), Gap: 10, Borders: core.Edges{Top: 1}, FlexShrink: core.NoShrink,
						},
						StyleFunc: func() core.Style {
							return core.Style{Background: colors.Inset(), BorderColor: colors.Line()}
						},
						Children: []core.Node{
							core.View{
								Style:    core.Style{FlexGrow: 1, FlexShrink: core.Shrink(1), MinWidth: core.Pt(0), Direction: core.Row, AlignItems: core.AlignCenter},
								Children: []core.Node{core.Dynamic(c.noticeStatus)},
							},
							ui.Button{Text: "检测 VPN 服务器", Variant: ui.ButtonOutline, Disabled: func() bool { c.refresh.Get(); return c.locked() || c.file.VPN.Protocol == "ssh" }, OnPress: c.probeGateway},
							ui.Button{Text: "还原", Variant: ui.ButtonOutline, Disabled: func() bool { c.notice.Get(); return !c.dirty || c.file.Path == "" }, OnPress: func() { c.load(c.path) }},
							button("保存配置", true, c.locked, func() { c.save() }),
						},
					})
			}),
		},
	}

	root := box("flex-1", shell, core.Dynamic(func(*core.Scope) core.Node { return c.modal(cx) }))
	root.OnFileDrop = func(uris []string) {
		if len(uris) != 1 {
			return
		}
		f, err := core.FileFromURL(uris[0])
		if err != nil {
			c.setNotice(noticeError, err.Error())
			return
		}
		c.leave(cx, func() { c.importFile(f.Path) })
	}
	return root
}
