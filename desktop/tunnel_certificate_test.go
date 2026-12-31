package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"uneasyconnect/internal/client"
)

func TestATrustTunnelCertificate(t *testing.T) {
	testATrustTunnelCertificate(t, "\x05\x85", "")
}

func TestATrustTunnelCertificateDirectReply(t *testing.T) {
	testATrustTunnelCertificate(t, "", "")
}

func TestATrustTunnelCertificateBatch(t *testing.T) {
	for _, choice := range []string{"certificate-all", "certificate-1"} {
		t.Run(choice, func(t *testing.T) {
			testATrustTunnelCertificate(t, "\x05\x85", choice)
		})
	}
}

type tunnelCertificateUI struct {
	client.CertificateUI
	prompts, saves atomic.Int32
}

func (ui *tunnelCertificateUI) ConfirmCertificates(ctx context.Context, path string, req client.CertificateRequest) []int {
	ui.prompts.Add(1)
	return ui.CertificateUI.ConfirmCertificates(ctx, path, req)
}

func (ui *tunnelCertificateUI) CertificateSaved(path string, file client.ProfileFile) {
	ui.saves.Add(1)
	ui.CertificateUI.CertificateSaved(path, file)
}

type testTunnelNode struct {
	address, pin string
	requests     atomic.Int32
}

func startTestTunnelNode(t *testing.T, key *rsa.PrivateKey, serial int64, prefix string) *testTunnelNode {
	t.Helper()
	cert := &x509.Certificate{SerialNumber: big.NewInt(serial), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	node, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { node.Close() })
	n := &testTunnelNode{address: node.Addr().String(), pin: fmt.Sprintf("%X", sha256.Sum256(der))}
	go func() {
		for {
			conn, err := node.Accept()
			if err != nil {
				return
			}
			conn.SetDeadline(time.Now().Add(5 * time.Second))
			var hello [3]byte
			if _, err := io.ReadFull(conn, hello[:]); err == nil {
				switch hello {
				case [3]byte{5, 1, 0x85}:
					io.WriteString(conn, prefix+"This is the packet return data used by TCP test \n")
				case [3]byte{5, 1, 0xd0}:
					n.requests.Add(1)
					conn.Write([]byte{5, 0xd0, 0x53, 0, 0, 2, '{', '}', 5, 0, 0, 1, 10, 20, 0, 9, 0, 0})
				}
			}
			conn.Close()
		}
	}()
	return n
}

func testATrustTunnelCertificate(t *testing.T, prefix, choice string) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	nodes := []*testTunnelNode{startTestTunnelNode(t, key, 1, prefix)}
	if choice != "" {
		nodes = append(nodes, startTestTunnelNode(t, key, 2, prefix))
	}
	var logins atomic.Int32
	portal := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/passport/v1/public/authConfig":
			fmt.Fprintf(w, `{"code":0,"data":{"pubKey":"%x","pubKeyExp":"65537","authServerInfoList":[{"authType":"auth/psw","loginDomain":"test"}]}}`, key.N)
		case "/passport/v1/auth/psw":
			logins.Add(1)
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "verified", Path: "/"})
			fmt.Fprint(w, `{"code":0,"data":{"ticket":"ticket"}}`)
		case "/passport/v1/user/onlineInfo":
			fmt.Fprint(w, `{"code":0,"data":{"username":"demo"}}`)
		case "/controller/v1/user/clientResource":
			wan := r.Host
			if len(nodes) > 1 {
				wan = nodes[1].address
			}
			fmt.Fprintf(w, `{"code":0,"data":{"appList":{"data":{"config":{"nodeGroupConf":{"majorNodeGroup":{"id":"g"},"nodeGroupList":[{"id":"g","addressInfo":[{"type":"wan","address":%q},{"type":"lan","address":%q}]}]}}}}}}`, wan, nodes[0].address)
		default:
			fmt.Fprint(w, `{"code":0}`)
		}
	}))
	defer portal.Close()
	dir := t.TempDir()
	path := filepath.Join(dir, "office.yaml")
	data := fmt.Sprintf("vpn: {protocol: atrust, server: '%s', username: demo, password: example}\nnetwork: {mode: socks, socks_listen: '127.0.0.1:0'}\nconnection: {tls: {ca: portal.pem}}\n", portal.URL)
	// Exercise the two stages together, starting with an untrusted portal.
	probeFirst := choice == "certificate-all"
	wantPortal, wantCA := "", "portal.pem"
	if probeFirst {
		data = strings.TrimSuffix(data, "connection: {tls: {ca: portal.pem}}\n")
		wantPortal, wantCA = fmt.Sprintf("%X", sha256.Sum256(portal.Certificate().Raw)), ""
	}
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "portal.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: portal.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	opts := []nsgotest.Option{nsgotest.Storage(map[string]string{})}
	if nsgotest.Target() == "" {
		opts = append(opts, nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	}
	var ui tunnelCertificateUI
	app := nsgotest.StartApp(t, func(cx *core.Scope) {
		c := start(cx, dir)
		ui.CertificateUI = c.manager.CertificateUI
		c.manager.CertificateUI = &ui
	}, opts...)
	main := app.Surface("title:UnEasyConnect")
	if probeFirst {
		main.Press("office")
		main.Press("检测 VPN 服务器")
		win := app.Surface("title:VPN 服务器检测 · office")
		win.WaitFor("加入白名单并重新检测", 4*time.Second)
		win.Find("text:" + wantPortal)
		win.Press("加入白名单并重新检测")
		win.WaitFor("text:当前登录方式和认证域匹配", 4*time.Second)
		win.Press("关闭")
		if logins.Load() != 0 || ui.prompts.Load() != 0 || ui.saves.Load() != 0 {
			t.Fatal("gateway detection started an authenticated session")
		}
		main.Press("保存配置")
		main.Press("连接概览")
	}
	prompt := func() *nsgotest.Surface {
		main.Press("连接")
		app.WaitUntil(8*time.Second, func() bool { return len(app.Surfaces()) > 1 })
		for _, n := range nodes {
			if n.requests.Load() != 0 {
				t.Fatal("tunnel traffic before confirmation", n.address)
			}
		}
		return app.Surface("title:确认 VPN 服务器证书 · office")
	}
	var cancelled int32
	if choice == "" {
		prompt().Press("取消连接")
		main.WaitForGone("text:全部断开", 5*time.Second)
		main.WaitFor(`label:"连接"`, 2*time.Second)
		if after, err := os.ReadFile(path); err != nil || string(after) != data {
			t.Fatal("cancel changed profile", err)
		}
		cancelled++
	}
	win := prompt()
	want := map[string]string{nodes[0].address: nodes[0].pin}
	if choice != "" {
		if win.Enabled("加入白名单并重试") {
			t.Fatal("multiple certificates were preselected")
		}
		// Match the selection to the displayed address, independent of probe order.
		label := win.Find("id:" + choice).Props.Label
		want = make(map[string]string)
		for _, n := range nodes {
			win.Find("text:" + n.pin)
			if choice == "certificate-all" || strings.HasSuffix(label, n.address) {
				want[n.address] = n.pin
			}
		}
		if choice != "certificate-all" && len(want) != 1 {
			t.Fatal("expected one node address in checkbox label", label)
		}
		win.Press("id:" + choice)
	}
	if nsgotest.Target() != "" {
		win.Screenshot("node-pin")
	}
	win.Press("加入白名单并重试")
	checkConnection := func(connections int32) {
		t.Helper()
		main.WaitFor("text:已连接", 10*time.Second)
		if logins.Load() != cancelled+connections || ui.prompts.Load() != cancelled+1 || ui.saves.Load() != 1 {
			t.Fatalf("unexpected counts after %d connections: logins=%d prompts=%d saves=%d", connections, logins.Load(), ui.prompts.Load(), ui.saves.Load())
		}
		var requests int32
		for _, n := range nodes {
			if _, ok := want[n.address]; !ok && n.requests.Load() != 0 {
				t.Fatal("unselected node received IP request", n.address)
			}
			requests += n.requests.Load()
		}
		if requests != connections {
			t.Fatal("expected a single authenticated tunnel request per connection")
		}
		app.WaitUntil(2*time.Second, func() bool { return main.Enabled("断开连接") })
		main.Press("断开连接")
		main.WaitForGone("text:全部断开", 5*time.Second)
	}
	checkConnection(1)
	if choice != "" {
		// An untrusted backup must not trigger a prompt when a saved node works.
		main.WaitFor(`label:"连接"`, 2*time.Second)
		main.Press("连接")
		checkConnection(2)
	}
	f, err := client.OpenProfile(path)
	if err != nil {
		t.Fatal(err)
	}
	if f.Connection.TLS.Fingerprint != wantPortal || f.Connection.TLS.CA != wantCA || f.VPN.ATrust == nil || !maps.Equal(f.VPN.ATrust.TunnelFingerprints, want) {
		t.Fatal("wrong trust scope")
	}
}
