package main

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"uneasyconnect/internal/client"
)

func TestCommandTemplateGuide(t *testing.T) {
	for _, key := range []string{"vpn.username", "vpn.password", "vpn.totp_code"} {
		templates := commandTemplates(key)
		if len(templates) != 3 {
			t.Fatalf("missing templates for %s", key)
		}
		for _, template := range templates {
			b, _ := json.Marshal(template.args)
			if !strings.Contains(passwordManagerGuide, string(b)) {
				t.Errorf("missing %s example for %s", template.name, key)
			}
		}
	}
	for _, key := range []string{"vpn.server", "vpn.totp_secret", "connection.timeout"} {
		if len(commandTemplates(key)) > 0 {
			t.Errorf("wrong credential template for %s", key)
		}
	}
}

func TestDesktopCommandTemplates(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("in-process editor")
	}
	dir := t.TempDir()
	a := nsgotest.StartApp(t, func(cx *core.Scope) { start(cx, dir) }, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	w := a.Surface("title:UnEasyConnect")
	w.Press("id:添加配置")
	w.Type("id:配置名称", "templates")
	w.Press("确定")
	w.Type("id:VPN 服务器地址", "https://vpn.example.com")
	for _, tc := range []struct{ label, provider string }{{"用户名", "pass"}, {"密码", "1Password"}, {"TOTP 密钥", "Bitwarden"}} {
		w.Press("id:" + tc.label + "来源")
		w.Press("外部命令")
		if w.Exists("id:还原命令") || strings.Contains(w.Dump(), "请替换示例") {
			t.Fatal("unexpected template controls")
		}
		input := w.Find("id:来源内容").Bounds()
		if w.Find("text:命令模板").Bounds().Origin.Y < input.Origin.Y+input.Size.Height {
			t.Fatal("command templates should be below the input")
		}
		w.Press(tc.provider)
		if tc.label == "密码" {
			w.Press("密码管理器配置指南")
			guide := a.Surface("title:密码管理器配置指南")
			guide.Find("id:密码管理器文档")
			guide.Press("关闭")
		}
		w.Press("应用")
	}
	w.Press("保存配置")
	w.Find("text:配置已保存")
	w.Press("id:密码来源")
	w.Press("Bitwarden")
	w.Press("取消")
	w.Press("id:密码来源")
	w.Press("应用")
	w.Press("保存配置")
	p, err := client.OpenProfile(filepath.Join(dir, "templates.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string][]string{
		"vpn.username":  {"pass", "show", "vpn/username"},
		"vpn.password":  {"op", "read", "op://Work/VPN/password"},
		"vpn.totp_code": {"bw", "get", "totp", "Company VPN"},
	} {
		if !slices.Equal(p.Sources[key].Command, want) {
			t.Fatalf("%s mismatch: %v", key, p.Sources[key].Command)
		}
	}
}
