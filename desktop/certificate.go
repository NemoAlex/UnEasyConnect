package main

import (
	"context"
	"strconv"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/desktop"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"
	"uneasyconnect/internal/client"
)

func (c *controller) ConfirmCertificates(ctx context.Context, path string, request client.CertificateRequest) []int {
	if len(request.Entries) == 0 {
		return nil
	}
	result := make(chan []int, 1)
	c.app.Post(func() {
		s := c.sessions[path]
		if s == nil || ctx.Err() != nil || c.quitting {
			result <- nil
			return
		}
		s.state = "等待确认证书"
		c.updateStatus()
		title := "确认 VPN 服务器证书"
		if request.SSH {
			title = "确认 SSH 主机公钥"
		}
		opts := desktop.WindowOptions{Title: title + " · " + c.name(path), Width: 660, Height: 460, Constraints: desktop.WindowConstraints{MinWidth: 480, MinHeight: 320}}
		if len(request.Entries) > 1 {
			opts.Width, opts.Height = 720, 620
			opts.Constraints = desktop.WindowConstraints{MinWidth: 560, MinHeight: 600}
		}
		var win *core.Window
		win = c.openWindow(opts, func(cx *core.Scope) core.Node {
			var accepted []int
			closeWindow := func() { win.Close() }
			stop := context.AfterFunc(ctx, func() { cx.Post(closeWindow) })
			cx.Cleanup(func() {
				stop()
				if c.sessions[path] != s || s.state != "等待确认证书" || ctx.Err() != nil || c.quitting {
					result <- nil
					return
				}
				if len(accepted) == 0 {
					c.stop(path)
				} else {
					s.state = "连接中"
					c.updateStatus()
				}
				result <- accepted
			})
			cx.OnKeyWith("escape", core.KeyOptions{When: core.KeyAlways}, closeWindow)
			return certificateForm(cx, request, closeWindow, func(indices []int) {
				accepted = indices
				closeWindow()
			})
		})
	})
	select {
	case <-ctx.Done():
		return nil
	case accepted := <-result:
		return accepted
	}
}

func certificateForm(cx *core.Scope, request client.CertificateRequest, cancel func(), confirm func([]int)) core.Node {
	colors := ui.ColorsOf(cx)
	multiple := len(request.Entries) > 1
	anyChanged := false
	for _, entry := range request.Entries {
		if entry.Changed {
			anyChanged = true
			break
		}
	}
	headerIcon := tintedIcon(lucide.ShieldCheck, 20, colors.Accent)
	if anyChanged {
		headerIcon = tintedIcon(lucide.ShieldAlert, 20, colors.Danger)
	}
	heading, server, action := "请核对证书指纹", "VPN 服务器  ", "加入白名单并重试"
	if request.SSH {
		heading, server, action = "请核对 SSH 主机指纹", "SSH 服务器  ", "本次信任并重试"
	}
	header := box("gap-2",
		box("flex-row items-center gap-2", headerIcon, text(heading, "text-lg font-semibold")),
		core.Text{Content: server + request.Server, Class: "text-sm font-mono", Selectable: core.SelectableOn},
		text("请先通过可信渠道核对指纹。无法确认时请取消连接。", "text-xs text-text-muted"))
	rows := box("gap-3")
	var choices, bulk []*core.Signal[bool]
	for i, entry := range request.Entries {
		changed := entry.Changed
		checked := core.NewSignal(cx, !multiple)
		choices = append(choices, checked)
		row := core.View{
			Style: core.Style{
				Padding: core.All(12), Gap: 6, CornerRadius: 10,
				BorderCurve: core.BorderCurveContinuous, BorderWidth: 1,
			},
			StyleFunc: func() core.Style {
				st := core.Style{Background: colors.Inset(), BorderColor: colors.Line()}
				if changed {
					st.BorderColor = ui.Alpha(colors.Danger(), 0.35)
				}
				return st
			},
		}
		label := "登录门户"
		if entry.Address != "" {
			label = "aTrust 隧道节点  " + entry.Address
		}
		if multiple {
			row.Children = append(row.Children, ui.Checkbox{TestID: "certificate-" + strconv.Itoa(i+1), Text: label, Checked: checked.Get, OnChange: checked.Set})
			if !entry.Changed {
				bulk = append(bulk, checked)
			}
		} else if entry.Address != "" {
			row.Children = append(row.Children, core.Text{Content: label, Class: "text-sm font-semibold", Selectable: core.SelectableOn})
		}
		if entry.Changed {
			warning := "证书指纹已变更，请重新核对"
			if multiple {
				warning = "证书指纹已变更，请单独核对并勾选"
			}
			row.Children = append(row.Children, box("flex-row items-center gap-1.5",
				tintedIcon(lucide.CircleAlert, 14, colors.Danger),
				text(warning, "text-xs font-semibold text-danger")))
		}
		row.Children = append(row.Children, core.Text{
			Content: entry.Message, Selectable: core.SelectableOn,
			Style:     core.Style{FontFamily: ui.Mono, FontSize: 12, LineHeight: 18},
			StyleFunc: textColor(colors.Code),
		})
		rows.Children = append(rows.Children, row)
	}
	count := func(group []*core.Signal[bool]) int {
		n := 0
		for _, checked := range group {
			if checked.Get() {
				n++
			}
		}
		return n
	}
	if len(bulk) > 0 {
		label := "全选"
		if len(bulk) != len(choices) {
			label = "全选（不含指纹已变更的证书）"
		}
		selected := core.NewMemo(cx, func() int { return count(bulk) })
		header.Children = append(header.Children, ui.Checkbox{TestID: "certificate-all", Text: label,
			Checked:       func() bool { return selected.Get() == len(bulk) },
			Indeterminate: func() bool { n := selected.Get(); return n > 0 && n < len(bulk) },
			OnChange: func(on bool) {
				cx.Batch(func() {
					for _, checked := range bulk {
						checked.Set(on)
					}
				})
			}})
	}
	selected := core.NewMemo(cx, func() int { return count(choices) })
	footer := core.View{
		Style: core.Style{
			Direction: core.Row, AlignItems: core.AlignCenter, JustifyContent: core.JustifyEnd,
			Gap: 8, Padding: core.Edges{Top: 12}, Borders: core.Edges{Top: 1}, FlexShrink: core.NoShrink,
		},
		StyleFunc: func() core.Style { return core.Style{BorderColor: colors.Line()} },
	}
	if multiple {
		footer.Children = append(footer.Children, core.Text{Class: "flex-1 text-xs text-text-muted", ContentFunc: func() string {
			return "已选 " + strconv.Itoa(selected.Get()) + " / " + strconv.Itoa(len(choices))
		}})
	}
	submit := button(action, true, func() bool { return selected.Get() == 0 }, func() {
		var indices []int
		for i, checked := range choices {
			if checked.GetUntracked() {
				indices = append(indices, i)
			}
		}
		if len(indices) > 0 {
			confirm(indices)
		}
	})
	footer.Children = append(footer.Children, button("取消连接", false, nil, cancel), submit)
	return box("flex-1 bg-background p-5 gap-4", header, core.Scroll{Class: "flex-1", Children: []core.Node{rows}}, footer)
}

func (c *controller) CertificateSaved(path string, file client.ProfileFile) {
	c.app.Post(func() {
		c.log(path, "证书指纹已加入白名单，正在重试")
		if c.path == path && !c.dirty {
			c.file = file
			c.resetRules()
			c.setNotice(noticeSuccess, "已更新证书白名单")
			c.redraw()
		}
	})
}
