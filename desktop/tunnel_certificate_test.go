package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"uneasyconnect/internal/client"
)

func TestATrustTunnelCertificate(t *testing.T) {
	testATrustTunnelCertificate(t, "\x05\x85")
}

func TestATrustTunnelCertificateDirectReply(t *testing.T) {
	testATrustTunnelCertificate(t, "")
}

func testATrustTunnelCertificate(t *testing.T, prefix string) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	node, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()
	var requests atomic.Int32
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
					requests.Add(1)
					conn.Write([]byte{5, 0xd0, 0x53, 0, 0, 2, '{', '}', 5, 0, 0, 1, 10, 20, 0, 9, 0, 0})
				}
			}
			conn.Close()
		}
	}()
	addr := node.Addr().String()
	portal := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/passport/v1/public/authConfig":
			fmt.Fprintf(w, `{"code":0,"data":{"pubKey":"%x","pubKeyExp":"65537","authServerInfoList":[{"authType":"auth/psw","loginDomain":"test"}]}}`, key.N)
		case "/passport/v1/auth/psw":
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "verified", Path: "/"})
			fmt.Fprint(w, `{"code":0,"data":{"ticket":"ticket"}}`)
		case "/passport/v1/user/onlineInfo":
			fmt.Fprint(w, `{"code":0,"data":{"username":"demo"}}`)
		case "/controller/v1/user/clientResource":
			fmt.Fprintf(w, `{"code":0,"data":{"appList":{"data":{"config":{"nodeGroupConf":{"majorNodeGroup":{"id":"g"},"nodeGroupList":[{"id":"g","addressInfo":[{"type":"wan","address":%q},{"type":"lan","address":%q}]}]}}}}}}`, r.Host, addr)
		default:
			fmt.Fprint(w, `{"code":0}`)
		}
	}))
	defer portal.Close()
	dir := t.TempDir()
	path := filepath.Join(dir, "office.yaml")
	data := fmt.Sprintf("vpn: {protocol: atrust, server: '%s', username: demo, password: example}\nnetwork: {mode: socks, socks_listen: '127.0.0.1:0'}\nconnection: {tls: {ca: portal.pem}}\n", portal.URL)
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
	app := nsgotest.StartApp(t, func(cx *core.Scope) { start(cx, dir) }, opts...)
	main := app.Surface("title:UnEasyConnect")
	prompt := func() *nsgotest.Surface {
		main.Press("连接")
		app.WaitUntil(8*time.Second, func() bool { return len(app.Surfaces()) > 1 })
		if requests.Load() != 0 {
			t.Fatal("tunnel traffic before confirmation")
		}
		return app.Surface("title:确认网关证书 · office")
	}
	prompt().Press("取消连接")
	main.WaitFor("text:1 个配置", 5*time.Second)
	if after, err := os.ReadFile(path); err != nil || string(after) != data {
		t.Fatal("cancel changed profile", err)
	}
	win := prompt()
	if nsgotest.Target() != "" {
		win.Screenshot("node-pin")
	}
	win.Press("加入白名单并重试")
	main.WaitFor("text:已连接 1 个 VPN", 10*time.Second)
	if requests.Load() != 1 {
		t.Fatal("expected a single authenticated tunnel request")
	}
	main.Press("断开连接")
	main.WaitFor("text:1 个配置", 5*time.Second)
	f, err := client.OpenProfile(path)
	if err != nil {
		t.Fatal(err)
	}
	if f.Connection.TLS.Fingerprint != "" || f.Connection.TLS.CA != "portal.pem" || f.VPN.ATrust == nil || f.VPN.ATrust.TunnelFingerprints[addr] != fmt.Sprintf("%X", sha256.Sum256(der)) {
		t.Fatal("wrong trust scope")
	}
}
