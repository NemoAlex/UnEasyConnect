package main

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/desktop"
	"github.com/nsgo-dev/nsgo/ui"
	"uneasyconnect/internal/client"
)

const localDataDialog = "本地存储数据"

func (c *controller) localDataRow() ui.FormRow {
	return ui.FormRow{Title: localDataDialog, Detail: "查看或清除自动生成的设备 ID、Cookie 和 SPA 换发凭据。", Control: ui.Button{
		Text: "查看与清除…", TestID: localDataDialog, Variant: ui.ButtonSecondary,
		Disabled: func() bool { c.changes.Get(); return c.file.Path == "" },
		OnPress:  func() { c.profileDialog(c.path, localDataDialog) },
	}}
}

func localDataWarning(kind client.LocalDataKind) string {
	switch kind {
	case client.LocalATrustID:
		return "清除 aTrust 设备 ID 会同时清除 Cookie 和 SPA 换发凭据。下次自动生成的 ID 会改变，可能需要重新激活。"
	case client.LocalTopsecID:
		return "清除后，下次使用自动生成的 TopSAP 设备 ID 时，客户端会生成新的 ID。"
	case client.LocalSPA:
		return "清除 SPA 换发凭据后，可能需要向管理员申请新的激活码。"
	case client.LocalCookies:
		return "清除此配置在本机保存的 Cookie 和当前进程中的 Cookie 后，下次登录可能需要重新验证。"
	default:
		return "将清除此配置自动生成的设备 ID、Cookie 和 SPA 换发凭据。下次连接可能需要重新验证或激活。"
	}
}

func cookieDetails(cookie client.CookieInfo) string {
	props := []string{cookie.Domain + cookie.Path}
	if cookie.Persistent {
		expiry := cookie.Expires.Local().Format("2006-01-02 15:04")
		if cookie.Expires.After(time.Now()) {
			props = append(props, expiry+" 到期")
		} else {
			props = append(props, "已过期 "+expiry)
		}
	} else {
		props = append(props, "仅当前进程")
	}
	if cookie.Secure {
		props = append(props, "Secure")
	}
	if cookie.HTTPOnly {
		props = append(props, "HttpOnly")
	}
	return strings.Join(props, " · ")
}

func (c *controller) localDataPanel(cx *core.Scope, panel ui.Dialog) core.Node {
	path := c.dialogPath
	file := c.file
	if path != c.path {
		file, _ = client.OpenProfile(path)
	}
	panel.Description = "仅管理「" + c.name(path) + "」自动保存的数据。清除不会修改 YAML 配置。"
	panel.Style.Width = core.Pt(570)
	pending := core.NewSignal(cx, client.LocalDataKind(0))
	expanded := core.NewSignal(cx, false)
	status := core.NewSignal(cx, "")
	revision := core.NewSignal(cx, 0)
	info, err := c.manager.LocalData(path)
	reload := func() {
		info, err = c.manager.LocalData(path)
		revision.Set(revision.GetUntracked() + 1)
	}
	busy := func() bool { c.changes.Get(); return c.sessions[path] != nil }
	clearButton := func(kind client.LocalDataKind, label string) ui.Button {
		return ui.Button{Text: "清除", Label: label, TestID: label, Variant: ui.ButtonOutline, Disabled: busy, OnPress: func() { status.Set(""); pending.Set(kind) }}
	}
	row := func(title, detail string, actions ...core.Node) core.Node {
		line := box("flex-row items-center gap-2", box("flex-1 min-w-0 gap-1", text(title, "text-sm font-medium"), text(detail, "text-xs text-text-muted")))
		line.Children = append(line.Children, actions...)
		return line
	}
	device := func(protocol, key, id string, manual bool, kind client.LocalDataKind) core.Node {
		title := protocol + " 设备 ID"
		if id != "" {
			title = protocol + " 自动生成的设备 ID"
		}
		if _, ok := file.Sources[key]; ok {
			title += "（当前使用外部来源）"
		} else if manual {
			title += "（当前由配置指定）"
		}
		if id == "" {
			return row(title, "未自动生成")
		}
		copyID := "复制" + protocol + "设备ID"
		return row(title, id, ui.Button{Text: "复制", Label: copyID, TestID: copyID, Variant: ui.ButtonGhost, OnPress: func() { cx.SetClipboard(id); status.Set("已复制 " + protocol + " 设备 ID") }}, clearButton(kind, "清除"+protocol+"设备ID"))
	}
	panel.Children = []core.Node{core.Dynamic(func(*core.Scope) core.Node {
		revision.Get()
		if k := pending.Get(); k != 0 {
			return text(localDataWarning(k), "text-sm")
		}
		list := box("gap-4")
		add := func(nodes ...core.Node) { list.Children = append(list.Children, nodes...) }
		if busy() {
			add(text("此配置正在使用，断开连接后可清除。", "text-sm text-text-muted"))
		}
		if err != nil {
			add(text("读取失败，"+err.Error(), "text-sm"))
			return list
		}
		v := file.VPN
		if v.Protocol == "atrust" || info.ATrustDeviceID != "" || info.HasSPA || len(info.Cookies) > 0 {
			add(device("aTrust", "vpn.atrust.device_id", info.ATrustDeviceID, v.ATrust != nil && v.ATrust.DeviceID != "", client.LocalATrustID))
			if info.HasSPA {
				add(row("SPA 换发凭据", "更新于 "+info.SPAUpdated.Local().Format("2006-01-02 15:04"), clearButton(client.LocalSPA, "清除SPA凭据")))
			} else {
				add(row("SPA 换发凭据", "未保存"))
			}
			if len(info.Cookies) == 0 {
				add(row("Cookie", "未保存"))
			} else {
				n := 0
				for _, cookie := range info.Cookies {
					if cookie.Persistent {
						n++
					}
				}
				show := expanded.Get()
				label := "查看详情"
				if show {
					label = "收起详情"
				}
				add(row("Cookie", fmt.Sprintf("本地文件 %d 条 · 仅当前进程 %d 条", n, len(info.Cookies)-n),
					button(label, false, nil, func() { expanded.Set(!show) }), clearButton(client.LocalCookies, "清除Cookie")))
				if show {
					for _, cookie := range info.Cookies {
						add(row(cookie.Name, cookieDetails(cookie)))
					}
				}
			}
		}
		if v.Protocol == "topsec" || info.TopsecDeviceID != "" {
			add(device("TopSAP", "vpn.topsec.device_id", info.TopsecDeviceID, v.Topsec != nil && v.Topsec.DeviceID != "", client.LocalTopsecID))
		}
		if len(list.Children) == 0 {
			add(text("此配置暂无自动保存的数据。", "text-sm text-text-muted"))
		}
		if _, statErr := os.Stat(info.Path); statErr == nil {
			add(row("本地文件", "设备 ID 和持久 Cookie 为明文，请勿分享此文件。", button("显示文件", false, nil, func() {
				desktop.RevealFile(cx, info.Path, func(err error) {
					if err != nil {
						status.Set(err.Error())
					}
				})
			})))
		}
		return list
	}), core.Dynamic(func(*core.Scope) core.Node {
		if msg := status.Get(); msg != "" {
			return text(msg, "text-sm text-text-muted")
		}
		return nil
	})}
	panel.Footer = []core.Node{core.Dynamic(func(*core.Scope) core.Node {
		revision.Get()
		if kind := pending.Get(); kind != 0 {
			return box("flex-row gap-2", button("取消", false, nil, func() { pending.Set(0) }), ui.Button{Text: "确认清除", Variant: ui.ButtonDanger, Disabled: busy, OnPress: func() {
				if busy() {
					return
				}
				if e := c.manager.ClearLocalData(path, kind); e != nil {
					status.Set("清除失败，" + e.Error())
					return
				}
				reload()
				pending.Set(0)
				status.Set("已清除所选数据")
			}})
		}
		empty := err == nil && info.ATrustDeviceID == "" && info.TopsecDeviceID == "" && !info.HasSPA && len(info.Cookies) == 0
		return box("flex-row flex-1 gap-2", ui.Button{Text: "清除全部", Variant: ui.ButtonDanger, Disabled: func() bool { return empty || busy() }, OnPress: func() { status.Set(""); pending.Set(client.LocalAll) }},
			box("flex-1"), button("刷新", false, nil, func() { status.Set(""); reload() }), button("关闭", true, nil, func() { c.dialog.Set("") }))
	})}
	return panel
}
