package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"uneasyconnect/internal/client"
)

func TestFieldSources(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("in-process editor")
	}
	dir := t.TempDir()
	a := nsgotest.StartApp(t, func(cx *core.Scope) { start(cx, dir) }, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	w := a.Surface("title:UnEasyConnect")
	w.Press("id:添加配置")
	w.Type("id:配置名称", "demo")
	w.Press("确定")
	w.Type("id:VPN 服务器地址", "https://vpn.example.com")
	w.Press("id:用户名来源")
	w.Press("环境变量")
	w.Type("id:来源内容", "VPN_USER")
	w.Press("应用")
	w.Press("id:密码来源")
	w.Press("外部命令")
	w.Type("id:来源内容", `["bw","get","password","Company VPN"]`)
	w.Press("应用")
	w.Find(`text:"bw"`)
	w.Press("id:TOTP 密钥来源")
	w.Press("外部命令")
	w.Type("id:来源内容", `["bw","get","totp","Company VPN"]`)
	w.Press("应用")
	w.Press("保存配置")
	w.Find("text:配置已保存")
	if len(w.Query(`text:"bw"`)) != 2 || w.Exists("text:Company VPN") {
		t.Fatal("password and TOTP summaries should show only the command name")
	}
	w.Press("id:TOTP来源")
	if got := w.Find("id:来源内容").Text; got != `["bw","get","totp","Company VPN"]` {
		t.Fatal("the TOTP source editor lost command arguments")
	}
	w.Press("取消")
	p := filepath.Join(dir, "demo.yaml")
	f, e := client.OpenProfile(p)
	if e != nil || f.Sources["vpn.username"].Env != "VPN_USER" || len(f.Sources["vpn.password"].Command) != 4 || len(f.Sources["vpn.totp_code"].Command) != 4 {
		t.Fatal(e, f.Sources)
	}
	w.Press("id:密码来源")
	if got := w.Find("id:来源内容").Text; got != `["bw","get","password","Company VPN"]` {
		t.Fatal("the password source editor lost command arguments")
	}
	w.Press("直接填写")
	w.Press("应用")
	w.Type("id:密码", "placeholder")
	w.Press("保存配置")
	f, e = client.OpenProfile(p)
	if e != nil || f.VPN.Password != "placeholder" || len(f.Sources) != 2 {
		t.Fatal(e, f.Sources)
	}
}

func TestFilePickerAcrossEditorRefresh(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("uses simulated file picker")
	}
	app, c := startOverview(t)
	w := app.Surface("title:UnEasyConnect")
	other := filepath.Join(c.dir, "远程接入.yaml")
	app.Post(func() {
		c.sessions[other] = &connection{state: "已连接", cancel: func() {}}
		c.updateStatus()
	})
	w.Press("id:远程接入的更多操作")
	app.ChoosePopup("删除…")
	w.Press("断开并删除")
	w.Press("总部办公")
	w.Press("连接方式")
	w.Press("SSH 隧道")
	w.Type("id:SSH 主机", "exit-test")
	w.Press("高级设置")
	path := c.path
	picked := filepath.Join(c.dir, "ssh-key")
	app.PickFiles = func(nsgotest.FilePick) []core.File {
		app.Post(func() { c.finished(other, nil) })
		return []core.File{{Path: picked}}
	}
	w.Press("id:选择SSH 私钥文件")
	if got := w.Find("id:SSH 私钥文件").Text; got != picked {
		t.Fatalf("after deleting another profile, field shows %q, want %q", got, picked)
	}
	w.Press("保存配置")
	saved, err := client.OpenProfile(path)
	if err != nil || saved.Connection.SSH.IdentityFile != picked {
		t.Fatalf("saved SSH identity = %q, err = %v", saved.Connection.SSH.IdentityFile, err)
	}

	// A reload of this same profile invalidates the picker, even on the same tab.
	app.PickFiles = func(nsgotest.FilePick) []core.File {
		app.Post(func() {
			c.load(path)
			c.tab.Set("连接方式")
		})
		return []core.File{{Path: filepath.Join(c.dir, "stale")}}
	}
	w.Press("id:选择SSH 私钥文件")
	if c.dirty || c.file.Connection.SSH.IdentityFile != picked || w.Find("id:SSH 私钥文件").Text != picked {
		t.Fatal("stale file selection modified the reloaded profile")
	}
}

func TestDesktopReadsSourcesWithoutPrompt(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("in-process editor")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "test.yaml")
	data := `vpn:
  protocol: easyconnect
  server: https://example.invalid
  username: {env: TEST_NAME}
  password: {command: ["missing-program-for-source-test","with spaces"]}
network: {mode: socks, socks_listen: "127.0.0.1:0"}
`
	t.Setenv("TEST_NAME", "hidden-value")
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	var c *controller
	app := nsgotest.StartApp(t, func(cx *core.Scope) { c = start(cx, dir); c.connect(path) }, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	app.WaitUntil(3*time.Second, func() bool { return !c.active() })
	if strings.Contains(c.history[path], "hidden-value") || !strings.Contains(c.history[path], "外部命令执行失败") {
		t.Fatal("expected command execution without exposing credentials", c.history[path])
	}
}

func TestProbeReadsSourcesWithoutPrompt(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("in-process editor")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "probe.yaml")
	data := `vpn:
  protocol: easyconnect
  server: {command: ["missing-program-for-source-test"]}
  username: demo
  password: demo
network: {mode: socks, socks_listen: "127.0.0.1:0"}
`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	app := nsgotest.StartApp(t, func(cx *core.Scope) {
		c := start(cx, dir)
		c.load(path)
		c.overview.Set(false)
	}, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	app.Surface("title:UnEasyConnect").Press("检测 VPN 服务器")
	app.Surface("title:VPN 服务器检测 · probe").WaitFor("text:外部命令执行失败", 3*time.Second)
}

func TestYAMLOnlySources(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("in-process editor")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "demo.yaml")
	data := `vpn:
  protocol: atrust
  server: {env: VPN_SERVER}
  username: demo
  password: {env: VPN_PASSWORD}
  atrust: {auth_domain: {env: VPN_DOMAIN}}
connection:
  transport: socks5
  proxy_url: {env: VPN_PROXY}
  timeout: {env: VPN_TIMEOUT}
network:
  mode: socks
  socks_listen: {env: VPN_LISTEN}
  hosts: {app.example: {env: APP_IP}, other.example: 10.0.0.1}
  dns: {mode: manual, servers: {env: VPN_DNS}, domains: [corp.example]}
`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	a := nsgotest.StartApp(t, func(cx *core.Scope) { start(cx, dir) }, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	w := a.Surface("title:UnEasyConnect")
	absent := func(ids ...string) {
		t.Helper()
		for _, id := range ids {
			if w.Exists("id:" + id) {
				t.Fatalf("unexpected control %s", id)
			}
		}
	}
	w.Press("配置")
	absent("VPN 服务器地址来源", "认证域来源", "VPN 服务器地址", "认证域")
	w.Find("id:用户名来源")
	w.Find("id:密码来源")
	w.Find("id:TOTP 密钥来源")
	w.Press("高级设置")
	absent("其他字段来源", "vpn.password来源", "vpn.server来源")
	w.Press("手机号短信")
	absent("手机号来源")
	w.Press("账号密码")
	w.Type("id:用户名", "1")
	w.Press("本机接入")
	absent("本地监听地址", "本地监听地址来源")
	w.Press("域名解析")
	absent("添加分域后缀", "添加DNS 服务器", "DNS 服务器1")
	w.Press("连接方式")
	absent("代理主机", "连接超时")
	if w.Exists("直连") {
		t.Fatal("external SOCKS5 shown as direct")
	}
	w.Press("保存配置")
	w.Find("text:配置已保存")
	f, e := client.OpenProfile(path)
	if e != nil || f.Connection.Transport != "socks5" || f.VPN.Username != "demo1" || len(f.Sources) != 8 || f.Sources["network.hosts.app.example"].Env != "APP_IP" || f.Network.Hosts["other.example"] != "10.0.0.1" || len(f.Network.DNS.Domains) != 1 {
		t.Fatal("YAML sources lost on save", e)
	}
	for key, env := range map[string]string{"vpn.server": "VPN_SERVER", "vpn.password": "VPN_PASSWORD", "vpn.atrust.auth_domain": "VPN_DOMAIN", "network.socks_listen": "VPN_LISTEN", "connection.timeout": "VPN_TIMEOUT", "connection.proxy_url": "VPN_PROXY", "network.dns.servers": "VPN_DNS"} {
		if f.Sources[key].Env != env {
			t.Error(key)
		}
	}
}

func TestGatewayDrafts(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("in-process editor")
	}
	dir := t.TempDir()
	a := nsgotest.StartApp(t, func(cx *core.Scope) { start(cx, dir) }, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	w := a.Surface("title:UnEasyConnect")
	w.Press("id:添加配置")
	w.Type("id:配置名称", "demo")
	w.Press("aTrust")
	w.Press("确定")
	w.Type("id:VPN 服务器地址", "https://example.invalid")
	w.Type("id:用户名", "demo")
	w.Type("id:密码", "example")
	w.Type("id:认证域", "office")
	id := "00112233445566778899aabbccddeeff"
	w.Type("id:设备 ID", id)
	w.Type("id:TOTP 密钥", "JBSWY3DPEHPK3PXP")
	w.Press("高级设置")
	w.Press("id:忽略 VPN 服务器证书错误")
	for _, label := range []string{"证书", "官方客户端", "浏览器交接"} {
		w.Press(label)
		if w.Enabled("id:忽略 VPN 服务器证书错误") || label != "证书" && w.Exists("id:认证域") {
			t.Fatal(label)
		}
	}
	w.Press("本机接入")
	w.Press("网页应用")
	if w.Exists("域名解析") {
		t.Fatal("web DNS tab")
	}
	w.Press("VPN 服务器")
	w.Press("TopSAP")
	w.Type("id:用户名", "top")
	w.Type("id:密码", "pass")
	save := func() client.ProfileFile {
		t.Helper()
		w.Press("保存配置")
		w.Find("text:配置已保存")
		f, err := client.OpenProfile(filepath.Join(dir, "demo.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	if f := save(); f.VPN.ATrust != nil || f.VPN.TOTPSecret != "" || f.Network.Mode != "socks" {
		t.Fatal("inactive protocol in file")
	}
	w.Find("id:TOTP 密钥来源")
	w.Type("id:TOTP 密钥", "MZXW6YTBOI")
	if f := save(); f.VPN.Protocol != "topsec" || f.VPN.TOTPSecret != "MZXW6YTBOI" {
		t.Fatal("TopSAP TOTP setting not saved")
	}
	w.Press("aTrust")
	if f := save(); f.Network.Mode != "web" || f.VPN.ATrust.LoginMethod != "portal" || f.VPN.ATrust.AuthDomain != "" || f.VPN.Password != "" || f.Connection.TLS.Verify != nil && !*f.Connection.TLS.Verify {
		t.Fatal("handoff draft")
	}
	w.Press("常规")
	f := save()
	if f.VPN.Username != "demo" || f.VPN.Password != "example" || f.VPN.ATrust.DeviceID != id || f.VPN.ATrust.AuthDomain != "office" || f.VPN.TOTPSecret != "JBSWY3DPEHPK3PXP" {
		t.Fatal("password draft")
	}
}

func TestFilePickerFields(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("uses simulated file picker")
	}
	dir := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(dir, "ca.pem")
	certPath := filepath.Join(dir, "client.pem")
	keyPath := filepath.Join(dir, "client.key")
	sshConfigPath := filepath.Join(dir, "ssh_config")
	sshKeyPath := filepath.Join(dir, "ssh-key")
	secretPath := filepath.Join(dir, "secret.txt")
	for path, content := range map[string][]byte{
		caPath:        pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		certPath:      pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		keyPath:       pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
		sshConfigPath: []byte("Host exit-test\n  HostName 127.0.0.1\n"),
		sshKeyPath:    pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
		secretPath:    []byte("top-secret\n"),
	} {
		if err := os.WriteFile(path, content, 0600); err != nil {
			t.Fatal(err)
		}
	}

	var nextPick string
	var gotTitle string
	a := nsgotest.StartApp(t, func(cx *core.Scope) { start(cx, dir) },
		nsgotest.Storage(map[string]string{}),
		nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	a.PickFiles = func(r nsgotest.FilePick) []core.File {
		gotTitle = r.Title
		if nextPick == "" {
			return nil
		}
		return []core.File{{Path: nextPick}}
	}

	w := a.Surface("title:UnEasyConnect")
	w.Press("id:添加配置")
	w.Type("id:配置名称", "files")
	w.Press("确定")
	w.Type("id:VPN 服务器地址", "https://vpn.example.com")
	w.Type("id:用户名", "demo")

	// Source dialog file picker.
	w.Press("id:密码来源")
	w.Press("文件")
	nextPick = secretPath
	w.Press("id:选择来源文件")
	if gotTitle != "选择来源文件" {
		t.Fatalf("source picker title = %q", gotTitle)
	}
	w.Press("应用")

	// Gateway advanced certificate file pickers.
	w.Press("高级设置")
	nextPick = caPath
	w.Press("id:选择CA 证书路径")
	nextPick = certPath
	w.Press("id:选择客户端证书")
	nextPick = keyPath
	w.Press("id:选择证书私钥")

	w.Press("id:忽略 VPN 服务器证书错误")
	if w.Enabled("id:选择CA 证书路径") {
		t.Fatal("CA file picker must be disabled when ignoring certificate errors")
	}
	if !w.Enabled("id:选择客户端证书") || !w.Enabled("id:选择证书私钥") {
		t.Fatal("client certificate pickers must remain enabled")
	}
	w.Press("id:忽略 VPN 服务器证书错误")

	// SSH outbound file pickers.
	w.Press("连接方式")
	w.Press("SSH 隧道")
	w.Type("id:SSH 主机", "exit-test")
	w.Press("高级设置")
	nextPick = sshConfigPath
	w.Press("id:选择SSH 配置文件")
	nextPick = sshKeyPath
	w.Press("id:选择SSH 私钥文件")

	w.Press("保存配置")
	w.Find("text:配置已保存")
	saved, err := client.OpenProfile(filepath.Join(dir, "files.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if saved.Sources["vpn.password"].File != secretPath {
		t.Fatalf("password file source = %+v, want %q", saved.Sources["vpn.password"], secretPath)
	}
	if saved.Connection.TLS.CA != caPath {
		t.Fatalf("CA = %q, want %q", saved.Connection.TLS.CA, caPath)
	}
	if saved.VPN.EasyConnect == nil || saved.VPN.EasyConnect.Certificate.Cert != certPath || saved.VPN.EasyConnect.Certificate.Key != keyPath {
		t.Fatalf("client cert = %+v", saved.VPN.EasyConnect)
	}
	if saved.Connection.SSH.ConfigFile != sshConfigPath || saved.Connection.SSH.IdentityFile != sshKeyPath {
		t.Fatalf("ssh files = %+v", saved.Connection.SSH)
	}
}

func TestUnifiedSOCKSEditor(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("in-process editor")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "office.yaml")
	if err := os.WriteFile(filepath.Join(dir, "研发.yaml"), []byte("vpn: {protocol: easyconnect, server: 'https://vpn.example', username: other, password: demo}\nnetwork: {mode: unified_socks, unified_id: lab}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	data := `vpn: {protocol: easyconnect, server: 'https://vpn.example', username: demo, password: demo}
network:
  mode: socks
  socks_listen: 127.0.0.1:1081
`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	a := nsgotest.StartApp(t, func(cx *core.Scope) { start(cx, dir) }, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	w := a.Surface("title:UnEasyConnect")
	w.Press("id:sidebar-panel >> office")
	w.Press("本机接入")
	w.Press("SOCKS5共享端口")
	if w.Exists("id:本地监听地址") {
		t.Fatal("independent port still visible")
	}
	w.Find("text:socks5h://127.0.0.1:17890")
	w.Press("网络设置")
	w.Clear("id:回环监听地址")
	w.Type("id:回环监听地址", "127.0.0.1:1099")
	w.Press("id:添加冲突规则")
	w.Paste("id:目标地址1", core.PasteEvent{Text: "app.example:443 = office\n10.1.2.3:80 = 研发"})
	w.Press("id:添加冲突规则")
	w.Type("id:目标地址3", "APP.example.")
	w.Type("id:端口3", "443")
	w.Press("保存网络设置")
	w.Find("text:请选择第 3 行使用的连接")
	w.Press("id:使用连接3")
	w.Press("role:option 研发")
	w.Press("保存网络设置")
	w.Find("text:第 3 行的目标地址和端口重复")
	w.Press("id:删除冲突规则3")
	w.Press("保存网络设置")
	w.Find("text:socks5h://127.0.0.1:1099")
	w.Press("复制")
	if a.Clipboard != "socks5h://127.0.0.1:1099" {
		t.Fatal(a.Clipboard)
	}
	if w.Exists("id:连接标识") {
		t.Fatal("unexpected identifier input")
	}
	w.Press("保存配置")
	w.Find("text:配置已保存")
	f, err := client.OpenProfile(path)
	if err != nil || f.Network.Mode != "unified_socks" || f.Network.UnifiedID != "" {
		t.Fatal("lost unified mode", err)
	}
	g, err := client.LoadGatewaySettings(filepath.Join(dir, "settings", "network.yaml"))
	if err != nil || g.Listen != "127.0.0.1:1099" || g.Routes["app.example:443"] != "office" || g.Routes["10.1.2.3:80"] != "lab" {
		t.Fatal("lost global settings", err)
	}
	w.Press("连接概览")
	w.Press("id:office的更多操作")
	a.ChoosePopup("重命名…")
	w.Clear("id:配置名称")
	w.Type("id:配置名称", "办公网络")
	w.Press("确定")
	w.Press("id:sidebar-panel >> 办公网络")
	w.Press("网络设置")
	w.Press("id:使用连接1")
	w.Press("role:option 办公网络")
	w.Press("保存网络设置")
	g, err = client.LoadGatewaySettings(filepath.Join(dir, "settings", "network.yaml"))
	if err != nil || g.Routes["10.1.2.3:80"] != "office" {
		t.Fatal(g.Routes, err)
	}
	w.Press("SOCKS5独立端口")
	w.Find("id:本地监听地址")
}

func TestNewUnifiedSOCKSProfile(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("in-process editor")
	}
	dir := t.TempDir()
	a := nsgotest.StartApp(t, func(cx *core.Scope) { start(cx, dir) }, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	w := a.Surface("title:UnEasyConnect")
	w.Press("id:更多操作")
	a.ChoosePopup(gatewayDialog)
	w.Clear("id:回环监听地址")
	w.Type("id:回环监听地址", "0.0.0.0:1080")
	w.Press("保存网络设置")
	w.Find("text:SOCKS5共享端口需要回环 IP 和非零端口")
	w.Clear("id:回环监听地址")
	w.Type("id:回环监听地址", "127.0.0.1:1098")
	w.Press("保存网络设置")
	w.Press("id:添加配置")
	w.Type("id:配置名称", "lab")
	w.Press("SOCKS5共享端口")
	w.Press("确定")
	w.Press("本机接入")
	w.Find("text:socks5h://127.0.0.1:1098")
	if w.Exists("id:本地监听地址") {
		t.Fatal("independent listener shown")
	}
}

func TestConflictSelection(t *testing.T) {
	choices := []gatewayChoice{{name: "办公网络", id: "office", legacy: "https://vpn.example"}, {name: "研发网络", id: "lab"}}
	if rows, err := parseConflictRows("git.example:443 = 不存在", choices); err == nil || len(rows) != 0 {
		t.Fatal("accepted unknown connection")
	}
	rows, err := parseConflictRows("git.example:443\n10.0.0.1:80 = 研发网络", choices)
	if err != nil || len(rows) != 2 || rows[0].owner != "" || rows[1].owner != "lab" {
		t.Fatal(rows, err)
	}
	if _, err := conflictRoutes(rows, choices); err == nil {
		t.Fatal("accepted missing selection")
	}
	rows[0] = savedConflictRow("git.example", "443", "https://vpn.example", choices)
	rows = append(rows, savedConflictRow("db.example", "443", "missing", choices))
	routes, err := conflictRoutes(rows, choices)
	if err != nil || routes["git.example:443"] != "office" || routes["db.example:443"] != "missing" {
		t.Fatal(routes, err)
	}
}

func TestSharedNetworkEditor(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("in-process editor")
	}
	dir := t.TempDir()
	for name, mode := range map[string]string{"办公": "tun", "研发": "unified_socks", "独立": "socks, socks_listen: '127.0.0.1:1098'"} {
		data := "vpn: {protocol: easyconnect, server: 'https://vpn.example', username: demo}\nnetwork: {mode: " + mode + "}\n"
		if err := os.WriteFile(filepath.Join(dir, name+".yaml"), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	a := nsgotest.StartApp(t, func(cx *core.Scope) { start(cx, dir) }, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	w := a.Surface("title:UnEasyConnect")
	w.Press("id:sidebar-panel >> 办公")
	w.Press("本机接入")
	w.Press("网络设置")
	w.Press("id:添加冲突规则")
	w.Paste("id:目标地址1", core.PasteEvent{Text: "10.20.1.0/16 = 办公\n*.corp.example = 研发"})
	w.Find("id:端口1")
	w.Find("id:端口2")
	w.Press("id:使用连接1")
	if w.Exists("role:option 独立") {
		t.Fatal("listed independent SOCKS")
	}
	w.Press("role:option 研发")
	w.Type("id:端口1", "8080")
	w.Press("id:使用连接1")
	w.Press("role:option 办公")
	w.Press("id:使用连接2")
	w.Press("role:option 办公")
	w.Press("保存网络设置")
	g, err := client.LoadGatewaySettings(filepath.Join(dir, "settings", "network.yaml"))
	if err != nil || len(g.Routes) != 2 || g.Routes["10.20.0.0/16:8080"] != "办公" || g.Routes["*.corp.example"] != "办公" {
		t.Fatal(g.Routes, err)
	}
	w.Press("id:sidebar-panel >> 研发")
	w.Press("本机接入")
	w.Press("网络设置")
	w.Find("id:目标地址2")
	w.Find("id:端口2")
}
