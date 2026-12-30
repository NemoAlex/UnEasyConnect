package main

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"software.sslmate.com/src/go-pkcs12"

	"uneasyconnect/internal/client"
)

func TestEasyConnectCertDraft(t *testing.T) {
	c := &controller{}
	v := &c.file.VPN
	v.Protocol = "easyconnect"
	v.EasyConnect = &client.EasyConnectOptions{}
	v.Username = "user"
	c.file.Sources = client.Sources{"vpn.password": {File: "source"}}
	off := false
	c.file.Connection.TLS.Verify = &off
	c.switchEasyConnectMethod("cert")
	if v.Username != "" || len(c.file.Sources) != 0 || !c.verificationRequired() || c.file.Connection.TLS.Verify != nil {
		t.Fatal("credentials retained or gateway verification disabled")
	}
	c.switchEasyConnectMethod("password")
	if v.Username != "user" || c.file.Sources["vpn.password"].File != "source" || c.verificationRequired() {
		t.Fatal("lost password draft")
	}
}

func TestEasyConnectPFXEditor(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("uses in-process editor")
	}
	dir := t.TempDir()
	s := httptest.NewTLSServer(nil)
	defer s.Close()
	pfx, err := pkcs12.Modern.Encode(s.TLS.Certificates[0].PrivateKey, s.Certificate(), nil, "demo file password")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "client.pfx")
	if err := os.WriteFile(path, pfx, 0600); err != nil {
		t.Fatal(err)
	}
	app := nsgotest.StartApp(t, func(cx *core.Scope) { start(cx, dir) }, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	app.PickFiles = func(r nsgotest.FilePick) []core.File { return []core.File{{Path: path}} }
	win := app.Surface("title:UnEasyConnect")
	win.Press("id:添加配置")
	win.Type("id:配置名称", "certdemo")
	win.Press("确定")
	win.Type("id:VPN 服务器地址", s.URL)
	win.Type("id:用户名", "previous")
	win.Type("id:密码", "unused")
	win.Press("客户端证书")
	if win.Exists("id:密码") || win.Exists("id:用户名") {
		t.Fatal("credential fields still present")
	}
	win.Press("高级设置")
	win.Press("id:选择客户端证书")
	win.Press("保存配置")
	win.Find("text:配置已保存")
	profile, err := client.OpenProfile(filepath.Join(dir, "certdemo.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	v := profile.VPN
	if v.EasyConnect == nil || v.EasyConnect.LoginMethod != "cert" || v.Username != "" || v.Password != "" || !strings.HasSuffix(v.EasyConnect.Certificate.Cert, "client.pfx") || v.EasyConnect.Certificate.Key != "" {
		t.Fatal("incorrect saved certificate profile")
	}
}
