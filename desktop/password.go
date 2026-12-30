package main

import (
	"context"
	"errors"
	"fmt"

	"github.com/nsgo-dev/nsgo/base"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/desktop"
	"github.com/nsgo-dev/nsgo/ui"
	"uneasyconnect/internal/client"
)

// PromptPassword waits on the connection goroutine. Only the app thread
// owns the window and the form, including cancellation during shutdown.
func (c *controller) PromptPassword(ctx context.Context, path string, req client.PasswordRequest) (client.PasswordAnswer, error) {
	result := make(chan client.PasswordAnswer, 1)
	c.app.Post(func() {
		s := c.sessions[path]
		if s == nil || ctx.Err() != nil || c.quitting {
			result <- client.PasswordAnswer{}
			return
		}
		s.state = "等待修改密码"
		c.updateStatus()
		var window *core.Window
		height := core.Points(360)
		if req.Rename {
			height = 430
		}
		window = c.openWindow(desktop.WindowOptions{Title: "修改密码 · " + c.name(path), Width: 480, Height: height,
			Constraints: desktop.WindowConstraints{MinWidth: 420, MinHeight: height}}, func(cx *core.Scope) core.Node {
			var name, next, confirm string
			var answer client.PasswordAnswer
			message := core.NewSignal(cx, "")
			stop := context.AfterFunc(ctx, func() { c.app.Post(func() { window.Close() }) })
			cx.Cleanup(func() {
				stop()
				if answer.Password == "" && c.sessions[path] == s && s.state == "等待修改密码" {
					c.log(path, "已取消修改密码")
					c.stop(path)
				}
				result <- answer
			})
			cancel := func() { window.Close() }
			cx.OnKeyWith("escape", core.KeyOptions{When: core.KeyAlways}, cancel)
			submit := func() {
				if ctx.Err() != nil {
					cancel()
					return
				}
				if err := req.ValidateUsername(name); err != nil {
					message.Set(err.Error())
					return
				}
				if err := req.Validate(next, confirm); err != nil {
					message.Set(err.Error())
					return
				}
				s.state = "正在修改密码"
				c.updateStatus()
				answer = client.PasswordAnswer{Username: name, Password: next}
				window.Close()
			}
			field := func(label string, value *string, first bool) core.Node {
				input := base.Input{Masked: true, AutoFocus: first && !req.Rename, OnChange: func(v string) { *value = v; message.Set("") }}
				input.Placeholder = "按上方要求设置新密码"
				if !first {
					input.Placeholder = "请再次输入新密码"
					input.OnSubmit = func(v string) { confirm = v; submit() }
				}
				return promptInput(label, input)
			}
			rules := "新密码不能与原密码相同。"
			if req.MinLength > 0 {
				rules = fmt.Sprintf("请设置至少 %d 个字符的新密码，且不能与原密码相同。", req.MinLength)
			}
			if req.Message != "" {
				rules += "\n" + req.Message
			}
			title, hint := "VPN 服务器要求修改密码", "修改成功后将更新此配置，并使用新密码重新登录。"
			var fields []core.Node
			if req.Rename {
				title, hint = "VPN 服务器要求修改账号名和密码", "修改成功后将更新此配置中的登录信息。"
				fields = append(fields, promptInput("新账号名", base.Input{
					Placeholder: "输入新的登录账号名", AutoFocus: true, OnChange: func(v string) { name = v; message.Set("") },
				}))
			}
			fields = append(fields, field("新密码", &next, true), field("确认新密码", &confirm, false))
			colors := ui.ColorsOf(cx)
			rulesBox := core.View{
				Style: core.Style{
					FlexGrow: 1, FlexShrink: core.Shrink(1), MinHeight: core.Pt(0),
					CornerRadius: 8, BorderWidth: 1, Overflow: core.Hidden,
				},
				StyleFunc: func() core.Style {
					return core.Style{Background: colors.Inset(), BorderColor: colors.Line()}
				},
				Children: []core.Node{core.Scroll{
					Class:    "flex-1 px-3 py-2",
					Children: []core.Node{core.Text{Content: rules, Class: "text-xs text-text-muted", Style: core.Style{LineHeight: 18}}},
				}},
			}
			return box("flex-1 gap-3 bg-background p-5",
				text(title+" · "+req.Username, "text-base font-semibold"),
				rulesBox,
				box("gap-3", fields...),
				dialogWarning(cx, message),
				text(hint, "text-xs text-text-muted"),
				box("flex-row justify-end gap-2", button("取消", false, nil, cancel), button("修改并保存", true, nil, submit)))
		})
	})
	select {
	case <-ctx.Done():
		return client.PasswordAnswer{}, ctx.Err()
	case next := <-result:
		if next.Password == "" {
			return client.PasswordAnswer{}, context.Canceled
		}
		return next, nil
	}
}

func (c *controller) PasswordSaved(path string, file client.ProfileFile, err error) {
	c.app.Post(func() {
		if s := c.sessions[path]; s != nil && s.state == "正在修改密码" {
			s.state = "重新登录中"
			c.updateStatus()
		}
		if errors.Is(err, client.ErrExternalPassword) || errors.Is(err, client.ErrExternalUsername) {
			if file.Path == path && c.path == path && !c.dirty {
				c.file = file
				c.redraw()
			}
			c.log(path, err.Error())
			c.showSessionError(path, "请更新外部登录信息", err.Error())
			return
		}
		if err != nil {
			message := "密码已修改，但未能保存到本地。请手动更新配置中的密码。"
			detail := message + err.Error()
			if errors.Is(err, client.ErrSaveCredentials) {
				message = client.ErrSaveCredentials.Error()
				detail = err.Error()
			}
			c.log(path, detail)
			c.showSessionError(path, "新密码未保存", message)
			return
		}
		c.log(path, "密码已修改并保存，正在重新登录")
		if c.path == path && !c.dirty {
			c.file = file
			c.setNotice(noticeSuccess, "密码已修改并保存")
			c.redraw()
		}
	})
}
