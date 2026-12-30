package main

import (
	"context"
	"errors"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/desktop"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"
	"uneasyconnect/internal/client"
)

func (c *controller) probeGateway() {
	if c.locked() || c.path == "" || !c.prepareEditor() {
		return
	}
	path, revision := c.path, c.editorRevision
	externalPin := c.external("connection.tls.fingerprint")
	probe, err := c.file.PrepareGatewayProbe(path, c.manager.ConfirmSource, c)
	if err != nil {
		c.setNotice(noticeError, err.Error())
		return
	}
	var w *core.Window
	w = c.openWindow(desktop.WindowOptions{Title: "VPN 服务器检测 · " + c.name(path), Width: 620, Height: 430, Constraints: desktop.WindowConstraints{MinWidth: 400, MinHeight: 280}}, func(cx *core.Scope) core.Node {
		ctx, cancel := context.WithCancel(cx.Context())
		cx.Cleanup(cancel)
		closeWindow := func() { w.Close() }
		cx.OnKeyWith("escape", core.KeyOptions{When: core.KeyAlways}, closeWindow)
		const loading = "正在读取 VPN 服务器登录信息…"
		result := core.NewSignal(cx, loading)
		pending := core.NewSignal[*client.ProbeCertificateError](cx, nil)
		run := func(probe func(context.Context) (string, error)) {
			go func() {
				summary, err := probe(c.reportContext(ctx, path))
				var cert *client.ProbeCertificateError
				if errors.As(err, &cert) && externalPin {
					summary = cert.Entry.Message + "\n\nVPN 服务器证书指纹由外部来源提供，请核对指纹并更新对应来源。"
					cert = nil
				} else if cert != nil {
					summary = "VPN 服务器  " + cert.Server + "\n\n" + cert.Entry.Message + "\n\n请先通过可信渠道核对指纹。确认后立即重试，点击「保存配置」才会写入文件。"
				} else if err != nil {
					summary = "检测失败\n" + primaryError(err)
				}
				c.app.Post(func() {
					if ctx.Err() == nil {
						pending.Set(cert)
						result.Set(summary)
					}
				})
			}()
		}
		accept := func() {
			cert := pending.GetUntracked()
			if cert == nil || ctx.Err() != nil || c.quitting {
				return
			}
			pending.Set(nil)
			if c.path != path || c.editorRevision != revision || c.locked() {
				result.Set("配置已更改或正在连接，请重新检测 VPN 服务器。")
				return
			}
			c.file.Connection.TLS.Fingerprint = cert.Fingerprint
			c.rulesDraft.pins = splitList(cert.Fingerprint)
			c.pinChanged.Set(c.pinChanged.GetUntracked() + 1)
			c.changed()
			c.setNotice(noticeWarn, "证书指纹已加入白名单，请保存配置")
			c.redraw()
			result.Set(loading)
			run(cert.Retry)
		}
		run(probe)
		colors := ui.ColorsOf(cx)
		copied := core.NewSignal(cx, false)
		copySeq := 0
		return box("flex-1 bg-background p-5 gap-4",
			core.Dynamic(func(*core.Scope) core.Node {
				if cert := pending.Get(); cert != nil {
					if cert.Entry.Changed {
						return box("flex-row items-center gap-2",
							tintedIcon(lucide.ShieldAlert, 20, colors.Danger),
							text("证书指纹已变更，请重新核对", "text-lg font-semibold text-danger"))
					}
					return box("flex-row items-center gap-2",
						tintedIcon(lucide.ShieldCheck, 20, colors.Accent),
						text("请核对 VPN 服务器证书指纹", "text-lg font-semibold"))
				}
				var lead core.Node = tintedIcon(lucide.Activity, 19, colors.Accent)
				if result.Get() == loading {
					lead = ui.Spinner{Size: 17, LineWidth: 2, Tint: colors.Accent}
				}
				return box("flex-row items-center gap-2", lead, text("VPN 服务器检测", "text-lg font-semibold"))
			}),
			core.View{
				Style: core.Style{
					FlexGrow: 1, FlexShrink: core.Shrink(1), MinHeight: core.Pt(0),
					CornerRadius: 10, BorderCurve: core.BorderCurveContinuous, BorderWidth: 1, Overflow: core.Hidden,
				},
				StyleFunc: func() core.Style {
					return core.Style{Background: colors.Inset(), BorderColor: colors.Line()}
				},
				Children: []core.Node{core.Scroll{
					Class: "flex-1 p-3.5",
					Children: []core.Node{core.Text{
						TestID: "检测结果", ContentFunc: result.Get, Selectable: core.SelectableOn,
						Style: core.Style{FontFamily: ui.Mono, FontSize: 12.5, LineHeight: 19},
						StyleFunc: func() core.Style {
							if result.Get() == loading {
								return core.Style{Color: colors.Muted()}
							}
							return core.Style{Color: colors.Code()}
						},
					}},
				}},
			},
			core.Dynamic(func(*core.Scope) core.Node {
				confirm := pending.Get() != nil
				copyBtn := ui.Button{
					Variant: ui.ButtonOutline,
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
						return "复制结果"
					},
					Disabled: func() bool { return result.Get() == loading },
					OnPress: func() {
						cx.SetClipboard(result.GetUntracked())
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
				row := box("flex-row items-center gap-2", copyBtn, box("flex-1"), button("日志", false, nil, func() { c.showLogs(path) }), button("关闭", !confirm, nil, closeWindow))
				if confirm {
					row.Children = append(row.Children, button("加入白名单并重新检测", true, nil, accept))
				}
				return row
			}))
	})
}
