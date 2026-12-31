package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/desktop"
	"uneasyconnect/internal/client"
)

func (c *controller) initProfiles(dir string) {
	c.dir = dir
	c.profileOrder = core.NewPersisted(c.app, "profileOrder", profileOrder{}, core.PersistOptions{})
	c.orderedPaths = core.NewMemoFunc(c.app, c.sortedProfilePaths, slices.Equal[[]string])
	c.manager.GatewaySettingsPath = filepath.Join(dir, "settings", "network.yaml")
	if err := os.MkdirAll(dir, 0700); err != nil {
		c.setNotice(noticeError, err.Error())
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		c.setNotice(noticeError, err.Error())
		return
	}
	for _, e := range entries {
		if e.Type().IsRegular() && strings.HasSuffix(e.Name(), ".yaml") {
			c.paths = append(c.paths, filepath.Join(dir, e.Name()))
		}
	}
	c.restoreProfileOrder()
	last, _ := c.app.Storage().GetItem("profilePath")
	if last != "" && !slices.Contains(c.paths, last) && filepath.Dir(last) != dir {
		// Bring the old single-profile installation into the library once.
		c.importFile(last)
		return
	}
	if len(c.paths) > 0 {
		if !slices.Contains(c.paths, last) {
			last = c.paths[0]
		}
		c.load(last)
	}
	for _, path := range c.paths {
		if err := client.MigrateLocalData(path); err != nil {
			c.setNotice(noticeWarn, "「"+c.name(path)+"」本地数据迁移失败，"+err.Error())
		}
	}
}

func (c *controller) name(path string) string {
	if path == "" {
		return ""
	}
	if name, ok := c.app.Storage().GetItem("name:" + path); ok {
		return name
	}
	return strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
}

func (c *controller) validName(name, except string) error {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\:*?\"<>|\n\r") || len(name) > 160 {
		return errors.New("请输入有效的配置名称")
	}
	for _, path := range c.paths {
		if path != except && strings.EqualFold(name, c.name(path)) {
			return errors.New("配置名称已存在")
		}
	}
	return nil
}

func (c *controller) nextPath(name string) string {
	for i := 1; ; i++ {
		base := name
		if i > 1 {
			base = fmt.Sprintf("%s-%d", name, i)
		}
		path := filepath.Join(c.dir, base+".yaml")
		if _, err := os.Lstat(path); err != nil && !slices.Contains(c.paths, path) {
			return path
		}
	}
}

func (c *controller) selectFile(path string, f client.ProfileFile) {
	c.editorRevision++
	c.file = f
	c.drafts = gatewayDrafts{}
	c.suspendedFingerprint = ""
	c.proxy = readProxy(f.Connection.ProxyURL)
	if f.Connection.Transport == "socks5" || f.Connection.UseProxy {
		c.proxy.mode = "socks5"
	}
	if f.Connection.Transport == "ssh" {
		c.proxy.mode = "ssh"
	}
	c.seconds = timeoutSeconds(f.Connection.Timeout)
	c.path = path
	if f.Path == "" {
		c.overview.Set(path == "")
	}
	c.dirty = f.Path == ""
	c.clearNotice()
	if c.requireVerification() {
		c.dirty = true
		c.setNotice(noticeWarn, "当前登录方式必须验证 VPN 服务器身份，已开启验证，请保存配置")
	}
	c.tab.Set("VPN 服务器")
	c.resetRules()
	if !c.dirty {
		c.app.Storage().SetItem("profilePath", path)
	}
	c.redraw()
}

func (c *controller) load(path string) bool {
	f, err := client.OpenProfile(path)
	if err != nil {
		c.setNotice(noticeError, err.Error())
		return false
	}
	c.selectFile(path, f)
	return true
}

func (c *controller) add(name string, f client.ProfileFile) {
	path := c.nextPath(name)
	c.paths = append(c.paths, path)
	c.app.Storage().SetItem("name:"+path, name)
	c.selectFile(path, f)
	c.recordProfileActivity(path)
}

func (c *controller) importFile(path string) {
	if slices.Contains(c.paths, path) {
		if c.load(path) {
			c.overview.Set(false)
		}
		return
	}
	f, err := client.OpenProfile(path)
	if err != nil {
		c.setNotice(noticeError, err.Error())
		return
	}
	name := strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
	if c.validName(name, "") != nil {
		for i := 1; ; i++ {
			name = fmt.Sprintf("导入配置 %d", i)
			if c.validName(name, "") == nil {
				break
			}
		}
	}
	f.ResolvePaths()
	f.Path = ""
	c.add(name, f)
	// The CLI's example files can be imported before credentials are filled in.
	if len(f.Sources) > 0 || !f.VPN.Topsec.PasswordLogin() || f.VPN.ATrust.BrowserLogin() || (f.VPN.ATrust != nil && (f.VPN.ATrust.LoginMethod == "cert" || f.VPN.ATrust.LoginMethod == "qrcode")) || f.VPN.Username != "" && (f.VPN.Password != "" || (f.VPN.ATrust != nil && f.VPN.ATrust.LoginMethod == "sms")) {
		if c.save() && len(f.Sources) > 0 {
			c.setNotice(noticeWarn, "此配置使用外部来源。检测或连接前请核对 VPN 服务器、文件和命令。")
		}
	}
}

func (c *controller) remove(path string) bool {
	if path == "" || c.sessions[path] != nil || !slices.Contains(c.paths, path) || filepath.Dir(path) != c.dir {
		return false
	}
	if path != c.path || c.file.Path != "" {
		if err := c.manager.ClearLocalData(path, client.LocalAll); err != nil {
			c.setNotice(noticeError, "清除本地数据失败，"+err.Error())
			return false
		}
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			c.setNotice(noticeError, err.Error())
			return false
		}
	}
	c.closeSessionError(path)
	c.clearLeaving(path)
	delete(c.history, path)
	delete(c.reports, path)
	c.app.Storage().RemoveItem("name:" + path)
	c.paths = slices.DeleteFunc(c.paths, func(p string) bool { return p == path })
	c.forgetProfileOrder(path)
	if last, _ := c.app.Storage().GetItem("profilePath"); last == path {
		c.app.Storage().RemoveItem("profilePath")
	}
	if path != c.path {
		c.redraw()
		return true
	}
	c.selectFile("", client.ProfileFile{})
	c.dirty = false
	if len(c.paths) > 0 {
		c.load(c.paths[0])
	}
	return true
}

func (c *controller) leave(cx *core.Scope, next func()) {
	if !c.dirty {
		next()
		return
	}
	path := c.path
	cx.ShowAlert(core.AlertConfig{Title: "保存对「" + c.name(path) + "」的修改？", Cancelable: true, Actions: []core.AlertAction{
		{Label: "保存"}, {Label: "放弃修改", Role: core.AlertDestructive}, {Label: "取消", Role: core.AlertCancel},
	}}, func(index int) {
		if c.path != path {
			return
		}
		switch index {
		case 0:
			if !c.save() {
				return
			}
		case 1:
			if c.file.Path == "" {
				c.remove(path)
			} else {
				c.load(path)
			}
		default:
			return
		}
		next()
	})
}

func (c *controller) pick(cx *core.Scope) {
	cx.PickFiles(core.PickFilesOptions{Title: "导入 VPN 配置", Types: []string{".yaml", ".yml"}}, func(files []core.File, err error) {
		if err != nil {
			c.setNotice(noticeError, err.Error())
		} else if len(files) > 0 {
			c.leave(cx, func() { c.importFile(files[0].Path) })
		}
	})
}

func (c *controller) profileDialog(path, kind string) {
	c.dialogPath = path
	c.dialog.Set(kind)
}

func (c *controller) renameItem(path string) desktop.MenuItem {
	return desktop.MenuItem{Label: "重命名…", Disabled: path == "" || c.sessions[path] != nil, OnSelect: func() {
		c.profileDialog(path, "重命名")
	}}
}

func (c *controller) duplicateItem(cx *core.Scope, path string) desktop.MenuItem {
	return desktop.MenuItem{Label: "创建副本…", Disabled: path == "" || path == c.path && c.dirty, OnSelect: func() {
		c.leave(cx, func() { c.profileDialog(path, "创建副本") })
	}}
}

func (c *controller) profileMenu(cx *core.Scope, path string, at core.Point) {
	unsaved := path == "" || (path == c.path && c.file.Path == "")
	desktop.PopupMenu(cx, []desktop.MenuItem{
		c.renameItem(path),
		c.duplicateItem(cx, path),
		{Label: localDataDialog + "…", Disabled: unsaved, OnSelect: func() { c.profileDialog(path, localDataDialog) }},
		{Label: "在文件管理器中显示", Disabled: unsaved, OnSelect: func() {
			desktop.RevealFile(cx, path, func(err error) {
				if err != nil {
					c.setNotice(noticeError, err.Error())
				}
			})
		}},
		{Separator: true},
		{Label: "删除…", Disabled: path == "" || c.pendingDelete != "", OnSelect: func() {
			c.profileDialog(path, "删除配置")
		}},
	}, at, nil)
}

func (c *controller) more(cx *core.Scope, at core.Point) {
	desktop.PopupMenu(cx, []desktop.MenuItem{
		{Label: "导入 YAML…", OnSelect: func() { c.pick(cx) }},
		{Label: gatewayDialog, OnSelect: func() { c.dialog.Set(gatewayDialog) }},
		{Separator: true},
		{Label: "检查更新", OnSelect: c.checkAndShowUpdate},
		{Label: aboutTitle, OnSelect: c.showAbout},
		{Separator: true},
		{Label: "退出应用", OnSelect: c.app.RequestQuit},
	}, at, nil)
}
