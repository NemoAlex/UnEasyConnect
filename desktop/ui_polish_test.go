package main

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"uneasyconnect/internal/client"
	"uneasyconnect/internal/resourceinfo"
)

func TestSecretRevealToggle(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("in-process editor")
	}
	dir := t.TempDir()
	app := nsgotest.StartApp(t, func(cx *core.Scope) { start(cx, dir) },
		nsgotest.Storage(map[string]string{}),
		nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	w := app.Surface("title:UnEasyConnect")
	w.Press("id:添加配置")
	w.Type("id:配置名称", "office")
	w.Press("确定")
	w.Press("aTrust")
	w.Type("id:VPN 服务器地址", "https://vpn.example.com")
	w.Type("id:用户名", "demo")
	w.Type("id:密码", "s3cr3t!")

	if !w.Find("id:密码").Input.Masked {
		t.Fatal("password should start masked")
	}
	w.Press("id:切换密码可见")
	if field := w.Find("id:密码"); field.Input.Masked || field.Text != "s3cr3t!" {
		t.Fatalf("password after reveal: masked=%v text=%q", field.Input.Masked, field.Text)
	}
	w.Type("id:密码", "99")
	w.Press("id:切换密码可见")
	if field := w.Find("id:密码"); !field.Input.Masked || field.Text != "s3cr3t!99" {
		t.Fatalf("password after re-mask: masked=%v text=%q", field.Input.Masked, field.Text)
	}

	w.Press("id:启用 SPA")
	w.Type("id:SPA 安全码", "AbC1-xyZ2-XpQr")
	if !w.Find("id:SPA 安全码").Input.Masked {
		t.Fatal("SPA code should start masked")
	}
	w.Press("id:切换SPA 安全码可见")
	if field := w.Find("id:SPA 安全码"); field.Input.Masked || field.Text != "AbC1-xyZ2-XpQr" {
		t.Fatalf("SPA after reveal: masked=%v text=%q", field.Input.Masked, field.Text)
	}
	w.Press("id:切换SPA 安全码可见")
	if field := w.Find("id:SPA 安全码"); !field.Input.Masked || field.Text != "AbC1-xyZ2-XpQr" {
		t.Fatalf("SPA after re-mask: masked=%v text=%q", field.Input.Masked, field.Text)
	}
}

func TestKeyboardShortcutsAndSearchClear(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("simulated desktop shortcuts")
	}
	dir := t.TempDir()
	app := nsgotest.StartApp(t, func(cx *core.Scope) { start(cx, dir) },
		nsgotest.Storage(map[string]string{}),
		nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	w := app.Surface("title:UnEasyConnect")

	// Empty sidebar displays a subtle placeholder note.
	w.Find("id:sidebar-panel >> text:暂无配置")

	// Cmd+N opens the new-profile dialog, and Return submits it.
	w.Key("meta+n")
	w.Type("id:配置名称", "office")
	w.Key("enter")
	w.WaitForGone("id:配置名称", time.Second)
	w.Find("id:VPN 服务器地址")

	// Cmd+S saves the edited profile.
	w.Type("id:VPN 服务器地址", "https://vpn.example.com")
	w.Type("id:用户名", "demo")
	w.Type("id:密码", "secret")
	w.Key("meta+s")
	w.Find("text:配置已保存")
	saved, err := client.OpenProfile(filepath.Join(dir, "office.yaml"))
	if err != nil || saved.VPN.Password != "secret" {
		t.Fatalf("Cmd+S did not save profile: %v", err)
	}

	// Cmd+F opens sidebar search, and the clear button resets the query.
	w.Key("meta+f")
	w.Find("id:搜索配置")
	w.Type("id:搜索配置", "missing")
	w.Find("text:没有匹配的配置")
	w.Press("id:清空搜索")
	if got := w.Find("id:搜索配置").Text; got != "" {
		t.Fatalf("clear search left %q", got)
	}
	w.Find("id:sidebar-panel >> text:office")
}

func TestCopyFeedbackAndOverviewPolish(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("in-process controller")
	}
	app, c := startOverview(t)
	w := app.Surface("title:UnEasyConnect")

	// Editing a profile and returning to overview shows an unsaved badge and dismissible notice bar.
	w.Press("总部办公")
	w.Type("id:用户名", "2")
	w.Press("返回连接概览")
	w.Find(`id:content >> text:"未保存"`)
	w.Find("id:关闭提示")
	w.Press("id:关闭提示")
	if w.Exists("id:关闭提示") {
		t.Fatal("overview notice bar did not dismiss")
	}
	w.Press("总部办公")
	w.Press("还原")

	// Connected SOCKS5 and TUN sessions support copy feedback in overview and editor.
	socksPath := filepath.Join(c.dir, "总部办公.yaml")
	tunPath := filepath.Join(c.dir, "远程接入.yaml")
	app.Post(func() {
		done := make(chan struct{})
		close(done)
		c.sessions[socksPath] = &connection{
			state: "已连接", protocol: "EasyConnect", gateway: "vpn.example.com",
			listen: "127.0.0.1:1081", connectedAt: c.app.Now(), cancel: func() {}, done: done,
		}
		c.sessions[tunPath] = &connection{
			state: "已连接", protocol: "aTrust", gateway: "vpn.example.com",
			tunnel: client.TunnelInfo{
				Interface: "utun8",
				IP:        netip.MustParseAddr("10.0.0.2"),
				Routes:    []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16")},
			},
			connectedAt: c.app.Now(), cancel: func() {}, done: done,
		}
		c.updateStatus()
	})
	w.Press("返回连接概览")
	w.WaitFor("text:127.0.0.1:1081", time.Second)
	w.Press("127.0.0.1:1081 · 复制")
	var got string
	app.Post(func() { c.app.ReadClipboard(func(s string) { got = s }) })
	app.Advance(50 * time.Millisecond)
	if got != "127.0.0.1:1081" {
		t.Fatalf("overview proxy copy = %q", got)
	}

	// Editor header copy button temporarily switches to 已复制 and then restores.
	w.Press("总部办公")
	w.Press("127.0.0.1:1081 · 复制")
	w.Find("text:127.0.0.1:1081 · 已复制")
	app.Clock.Advance(2 * time.Second)
	app.Advance(50 * time.Millisecond)
	w.Find("text:127.0.0.1:1081 · 复制")

	// Session logs window closes on Escape.
	w.Press("日志")
	logs := app.Surface("title:会话日志 · 总部办公")
	logs.Key("escape")
	if reqs := logs.Window(); len(reqs) == 0 || reqs[len(reqs)-1].Action != nsgotest.WindowClose {
		t.Fatalf("Escape did not close logs window: %v", reqs)
	}
}

func TestResourceCatalogPolish(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("uses simulated clipboard")
	}
	var entries []resourceinfo.Entry
	for i := 1; i <= 31; i++ {
		entries = append(entries, resourceinfo.Entry{
			Name: fmt.Sprintf("服务 %d", i), Address: fmt.Sprintf("10.0.0.%d", i), Port: "443",
		})
	}
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		return resourceInfoView(cx, entries)
	}, nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))

	app.Find("text:第 1 / 2 页")
	app.Type("id:搜索资源", "服务 31")
	app.Find("text:10.0.0.31")
	app.Press("复制地址")
	if app.Clipboard != "10.0.0.31" {
		t.Fatalf("copied resource address = %q", app.Clipboard)
	}
	app.Press("id:清空资源搜索")
	if got := app.Find("id:搜索资源").Text; got != "" {
		t.Fatalf("resource search not cleared: %q", got)
	}
	app.Find("text:第 1 / 2 页")
}

func TestDialogWarningHiddenWhenValid(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("in-process dialog")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "office.yaml"), []byte("vpn: {protocol: easyconnect, server: 'https://vpn.example.com', username: demo, password: demo}\nnetwork: {mode: socks, socks_listen: '127.0.0.1:1081'}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	app := nsgotest.StartApp(t, func(cx *core.Scope) { start(cx, dir) },
		nsgotest.Storage(map[string]string{}),
		nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	w := app.Surface("title:UnEasyConnect")
	w.Press("id:添加配置")
	w.Type("id:配置名称", "office")
	w.Press("确定")
	w.Find("text:配置名称已存在")
	w.Type("id:配置名称", "-2")
	if w.Exists("text:配置名称已存在") {
		t.Fatal("stale validation error remained after editing")
	}
	w.Key("enter")
	w.WaitForGone("id:配置名称", time.Second)
	w.Find("id:sidebar-panel >> text:office-2")
}

func TestSidebarMoreButtonVerticallyCentered(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("in-process layout check")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "office.yaml"), []byte("vpn: {protocol: easyconnect, server: 'https://vpn.example.com', username: demo, password: demo}\nnetwork: {mode: unified_socks}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	app := nsgotest.StartApp(t, func(cx *core.Scope) { start(cx, dir) },
		nsgotest.Storage(map[string]string{}),
		nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	w := app.Surface("title:UnEasyConnect")
	w.Press("id:sidebar-panel >> text:office")
	title := w.Find("id:sidebar-panel >> text:office").Bounds()
	sub := w.Find("id:sidebar-panel >> text:EasyConnect · SOCKS5共享端口 · 17890").Bounds()
	more := w.Find("id:配置更多操作")
	row := more.Parent
	for row != nil && row.Bounds().Size.Height <= more.Bounds().Size.Height+4 {
		row = row.Parent
	}
	if row == nil {
		t.Fatal("could not locate outer sidebar item row")
	}
	rb := row.Bounds()
	btn := more.Bounds()
	rowCenter := rb.Origin.Y + rb.Size.Height/2
	textCenter := (title.Origin.Y + sub.Origin.Y + sub.Size.Height) / 2
	btnCenter := btn.Origin.Y + btn.Size.Height/2
	if diff := rowCenter - btnCenter; diff < -0.5 || diff > 0.5 {
		t.Fatalf("sidebar more button center = %v, row center = %v (row=%v, btn=%v)", btnCenter, rowCenter, rb, btn)
	}
	if diff := textCenter - btnCenter; diff < -1 || diff > 1 {
		t.Fatalf("sidebar more button center = %v, two-line text center = %v (title=%v, sub=%v, btn=%v)", btnCenter, textCenter, title, sub, btn)
	}
}
