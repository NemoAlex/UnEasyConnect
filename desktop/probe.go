package main

import (
	"context"
	"errors"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/desktop"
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
		c.notice.Set(err.Error())
		return
	}
	var w *core.Window
	w = c.openWindow(desktop.WindowOptions{Title: "网关检测 · " + c.name(path), Width: 620, Height: 430, Constraints: desktop.WindowConstraints{MinWidth: 400, MinHeight: 280}}, func(cx *core.Scope) core.Node {
		ctx, cancel := context.WithCancel(cx.Context())
		cx.Cleanup(cancel)
		closeWindow := func() { w.Close() }
		cx.OnKeyWith("escape", core.KeyOptions{When: core.KeyAlways}, closeWindow)
		const loading = "正在读取网关登录信息…"
		result := core.NewSignal(cx, loading)
		pending := core.NewSignal[*client.ProbeCertificateError](cx, nil)
		run := func(probe func(context.Context) (string, error)) {
			go func() {
				summary, err := probe(c.reportContext(ctx, path))
				var cert *client.ProbeCertificateError
				if errors.As(err, &cert) && externalPin {
					summary = cert.Entry.Message + "\n\n网关证书指纹由外部来源提供，请核对指纹并更新对应来源。"
					cert = nil
				} else if cert != nil {
					summary = "配置网关  " + cert.Server + "\n\n" + cert.Entry.Message + "\n\n请先通过可信渠道核对指纹。确认后立即重试，点击「保存配置」才会写入文件。"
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
				result.Set("配置已更改或正在连接，请重新检测网关。")
				return
			}
			c.file.Connection.TLS.Fingerprint = cert.Fingerprint
			c.rulesDraft.pins = splitList(cert.Fingerprint)
			c.pinChanged.Set(c.pinChanged.GetUntracked() + 1)
			c.changed()
			c.notice.Set("证书指纹已加入白名单，请保存配置")
			c.redraw()
			result.Set(loading)
			run(cert.Retry)
		}
		run(probe)
		return box("flex-1 bg-background p-5 gap-4",
			core.Dynamic(func(*core.Scope) core.Node {
				if cert := pending.Get(); cert != nil {
					if cert.Entry.Changed {
						return text("证书指纹已变更，请重新核对", "text-lg font-semibold text-danger")
					}
					return text("请核对网关证书指纹", "text-lg font-semibold")
				}
				return text("网关检测", "text-lg font-semibold")
			}),
			core.Scroll{Class: "flex-1", Children: []core.Node{core.Text{TestID: "检测结果", ContentFunc: result.Get, Class: "text-sm", Selectable: core.SelectableOn}}},
			core.Dynamic(func(*core.Scope) core.Node {
				confirm := pending.Get() != nil
				row := box("flex-row justify-end gap-2", button("日志", false, nil, func() { c.showLogs(path) }), button("关闭", !confirm, nil, closeWindow))
				if confirm {
					row.Children = append(row.Children, button("加入白名单并重新检测", true, nil, accept))
				}
				return row
			}))
	})
}
