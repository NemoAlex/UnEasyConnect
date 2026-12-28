package client

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"uneasyconnect/internal/socks5"
)

func unifiedAddress(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

// Two independent portals advertise the same domain and IPv4 subnet.
func unifiedGateway(t *testing.T, user string, calls *atomic.Int32) string {
	return unifiedDomainGateway(t, user, calls, []string{"lab"})
}

func unifiedDomainGateway(t *testing.T, user string, calls *atomic.Int32, domains []string) string {
	var entries []string
	for _, domain := range domains {
		entries = append(entries, fmt.Sprintf(`{"authType":"auth/psw","loginDomain":%q}`, domain))
	}
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var addr string
	portal := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/passport/v1/public/authConfig":
			fmt.Fprintf(w, `{"code":0,"data":{"pubKey":"%x","pubKeyExp":"65537","authServerInfoList":[%s]}}`, key.N, strings.Join(entries, ","))
		case "/passport/v1/auth/psw":
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "verified", Path: "/"})
			fmt.Fprint(w, `{"code":0,"data":{"ticket":"ticket"}}`)
		case "/passport/v1/user/onlineInfo":
			fmt.Fprintf(w, `{"code":0,"data":{"username":%q}}`, user)
		case "/controller/v1/user/clientResource":
			fmt.Fprintf(w, `{"code":0,"data":{"appList":{"data":{"appInfo":[{"apps":[{"ID":"app","NodeGroupID":"g","AccessModel":"L3VPN","addrPretend":true,"AddressList":[{"Protocol":"tcp","Port":"443","Host":"%s.example"},{"Protocol":"tcp","Port":"443","Host":"10.4.%d.0/24"},{"Protocol":"tcp","Port":"443","Host":"same.example"},{"Protocol":"tcp","Port":"443","Host":"10.2.0.0/24"}]}]}],"config":{"nodeGroupConf":{"majorNodeGroup":{"id":"g"},"nodeGroupList":[{"id":"g","addressInfo":[{"type":"wan","address":%q}]}]}}}}}}`, user, len(user), addr)
		default:
			fmt.Fprint(w, `{"code":0}`)
		}
	}))
	t.Cleanup(portal.Close)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", portal.TLS)
	if err != nil {
		t.Fatal(err)
	}
	addr = ln.Addr().String()
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(10 * time.Second))
				var hello [3]byte
				if _, err := io.ReadFull(c, hello[:]); err != nil {
					return
				}
				if hello[2] == 0x85 {
					io.WriteString(c, "\x05\x85This is the packet return data used by TCP test \n")
					return
				}
				var header [4]byte
				if _, err := io.ReadFull(c, header[:]); err != nil {
					return
				}
				io.CopyN(io.Discard, c, int64(binary.BigEndian.Uint16(header[2:])))
				if _, err := io.ReadFull(c, header[:]); err != nil {
					return
				}
				size := 6
				if header[3] == 3 {
					io.ReadFull(c, header[:1])
					size = int(header[0]) + 2
				}
				io.CopyN(io.Discard, c, int64(size))
				if hello[2] == 0x81 {
					calls.Add(1)
				}
				c.Write([]byte{5, hello[2], 0x53, 0, 0, 2, '{', '}', 5, 0, 0, 1, 10, 20, 0, 9, 0, 0})
				if hello[2] == 0x81 {
					io.Copy(c, c)
				}
			}()
		}
	}()
	return portal.URL
}

type readyWriter chan struct{}

func (w readyWriter) Write(b []byte) (int, error) {
	if strings.Contains(string(b), "VPN ready") {
		w <- struct{}{}
	}
	return len(b), nil
}

func TestUnifiedCLI(t *testing.T) {
	for _, flag := range []string{"-socks-settings", "-network-settings"} {
		t.Run(flag, func(t *testing.T) { runUnifiedCLI(t, flag) })
	}
}

func runUnifiedCLI(t *testing.T, flag string) {
	t.Setenv("UE_UNIFIED_TEST_LOGIN", "demo")
	var ca, cb, cc atomic.Int32
	a, b := unifiedGateway(t, "demo", &ca), unifiedGateway(t, "other", &cb)
	listen, one, two := unifiedAddress(t), unifiedAddress(t), unifiedAddress(t)
	profile := func(server, local, login, mode string) string {
		path := writeConfig(t, fmt.Sprintf(`vpn: {protocol: atrust, server: '%s', username: %s, password: example, atrust: {auth_domain: lab}}
connection: {reconnect: false, tls: {verify: false}}
network:
  mode: %s
  socks_listen: '%s'
`, server, login, mode, local))
		f, err := OpenProfile(path)
		if err != nil {
			t.Fatal(err)
		}
		if server == a {
			f.Network.Hosts = map[string]string{"service.example.internal": "10.4.4.10"}
			path = filepath.Join(filepath.Dir(path), "office.yaml")
		} else if server == b {
			path = filepath.Join(filepath.Dir(path), "lab.yaml")
		}
		if err = f.Save(path); err != nil {
			t.Fatal(err)
		}
		return path
	}
	settings := writeConfig(t, fmt.Sprintf("listen: %s\nroutes:\n  'same.example:443': '%s'\n  '10.2.0.7:443': '%s'\n", listen, "office", b))
	if flag == "-network-settings" {
		settings = writeConfig(t, fmt.Sprintf(`socks: {listen: %s}
routes:
  - {target: same.example, port: 443, profile: office}
  - {target: 10.2.0.6/31, profile: lab}
`, listen))
	}
	args := []string{flag, settings, "-config", profile(a, one, "{env: UE_UNIFIED_TEST_LOGIN}", "unified_socks"), "-config", profile(b, one, "other", "unified_socks"), "-config", profile(unifiedGateway(t, "third", &cc), two, "third", "socks")}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	ready := make(readyWriter, 3)
	done := make(chan error, 1)
	go func() { done <- Run(ctx, args, ready) }()
	for range 3 {
		select {
		case <-ready:
		case err := <-done:
			t.Fatal(err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	check := func(proxy, target string, ok bool) {
		d, err := socks5.New("socks5h://"+proxy, 6*time.Second)
		if err != nil {
			t.Error(err)
			return
		}
		c, err := d.DialContext(ctx, "tcp", target)
		if (err == nil) != ok {
			t.Errorf("%s via %s: %v", target, proxy, err)
		}
		if c != nil {
			defer c.Close()
			c.SetDeadline(time.Now().Add(2 * time.Second))
			io.WriteString(c, "ping")
			var buf [4]byte
			if _, err := io.ReadFull(c, buf[:]); err != nil || string(buf[:]) != "ping" {
				t.Errorf("echo: %v", err)
			}
		}
	}
	unused, err := net.Listen("tcp", one)
	if err != nil {
		t.Fatal("unexpected independent listener", err)
	}
	unused.Close()
	check(listen, "third.example:443", false)
	check(listen, "Same.Example.:443", true)
	if ca.Load() != 1 || cb.Load() != 0 {
		t.Error("wrong domain owner", ca.Load(), cb.Load())
	}
	check(listen, "10.2.0.7:443", true)
	check(listen, "10.2.0.8:443", false)
	check(listen, "same.example:80", false)
	check(listen, "10.3.0.7:443", false)
	if ca.Load() != 1 || cb.Load() != 1 {
		t.Error("unexpected gateway calls", ca.Load(), cb.Load())
	}
	check(listen, "demo.example:443", true)
	check(listen, "10.4.5.7:443", true)
	if ca.Load() != 2 || cb.Load() != 2 {
		t.Error("auto matching failed", ca.Load(), cb.Load())
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() { check(listen, "same.example:443", true) })
		wg.Go(func() { check(two, "same.example:443", true) })
	}
	wg.Wait()
	if ca.Load() != 6 || cb.Load() != 2 || cc.Load() != 4 {
		t.Error("wrong concurrent ownership")
	}
	check(listen, "service.example.internal:443", true)
	check(listen, "service.example.internal:80", false)
	if ca.Load() != 7 || cb.Load() != 2 {
		t.Fatal("wrong mapped target owner")
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

type mockGateway struct{ calls atomic.Int32 }

func (d *mockGateway) DialContext(context.Context, string, string) (net.Conn, error) {
	d.calls.Add(1)
	a, b := net.Pipe()
	go func() { defer b.Close(); io.Copy(io.Discard, b) }()
	return a, nil
}

func TestUnifiedLifecycle(t *testing.T) {
	m := &Manager{}
	a, b := testSession(t, m, "a"), testSession(t, m, "b")
	u := GatewaySettings{Listen: unifiedAddress(t), Routes: map[string]string{"same.example:443": "a", "10.0.0.1:80": "b"}}
	cfg := Config{connectionState: connectionState{Username: "alice", unified: &u}, Server: "a", Mode: "unified_socks", Protocol: "easyconnect"}
	if err := u.validate(); err != nil {
		t.Fatal(err)
	}
	if err := a.joinUnified(&cfg); err != nil {
		t.Fatal(err)
	}
	if err := b.joinUnified(&cfg); err == nil {
		t.Fatal("duplicate owner")
	}
	cfg.Server = "b"
	for _, change := range []func(*GatewaySettings){

		func(v *GatewaySettings) { v.Routes = map[string]string{"same.example:443": "b"} },
		func(v *GatewaySettings) { v.Listen = "0.0.0.0:9000" },
	} {
		v := u
		change(&v)
		cfg.unified = &v
		if err := b.joinUnified(&cfg); err == nil {
			t.Fatal("accepted conflicting profile")
		}
	}
	cfg.unified = &u
	if err := b.joinUnified(&cfg); err != nil {
		t.Fatal(err)
	}
	udp, err := net.DialTimeout("tcp", u.Listen, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	udp.SetDeadline(time.Now().Add(3 * time.Second))
	udp.Write([]byte{5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	var reply [12]byte
	if _, err := io.ReadFull(udp, reply[:]); err != nil || reply[3] != 7 {
		t.Fatal("UDP ASSOCIATE not rejected", reply, err)
	}
	d1, d2 := &mockGateway{}, &mockGateway{}
	allow := func(string, uint16) bool { return true }
	h := a.hub
	offB := h.publish(t.Context(), "b", d2, allow)
	defer offB()
	dial := func(ok bool) net.Conn {
		c, err := h.DialContext(t.Context(), "tcp", "same.example:443")
		if (err == nil) != ok {
			t.Fatalf("want %t, got %v", ok, err)
		}
		return c
	}
	dial(false)
	off := h.publish(t.Context(), "a", d1, allow)
	c := dial(true)
	off()
	c.SetDeadline(time.Now().Add(time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("old connection survived", err)
	}
	dial(false)
	off = h.publish(t.Context(), "a", d1, func(string, uint16) bool { return false })
	dial(false)
	off()
	off = h.publish(t.Context(), "a", d1, allow)
	dial(true).Close()
	off()
	if d1.calls.Load() != 2 || d2.calls.Load() != 0 {
		t.Fatal("wrong gateway or fallback")
	}
}

func TestUnifiedDefaultListen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "socks.yaml")
	settings, err := LoadGatewaySettings(path)
	if err != nil || settings.Listen != "127.0.0.1:17890" {
		t.Fatal(settings.Listen, err)
	}
	settings.Listen = "127.0.0.1:1080"
	if err := settings.Save(path); err != nil {
		t.Fatal(err)
	}
	saved, err := LoadGatewaySettings(path)
	if err != nil || saved.Listen != settings.Listen {
		t.Fatal(saved.Listen, err)
	}
}

func TestUnifiedValidation(t *testing.T) {
	input := strings.Replace(minimalConfig, "mode: tun", "mode: unified_socks", 1)
	if cfg, err := loadConfig(writeConfig(t, input)); err != nil || cfg.Mode != "unified_socks" {
		t.Fatal("automatic configuration", err)
	}
	if _, err := loadConfig(writeConfig(t, input+"  socks_listen: {env: UE_UNUSED_SOCKS_LISTEN_123}\n")); err != nil {
		t.Fatal("read unused listener source", err)
	}
	if _, err := loadConfig(writeConfig(t, strings.Replace(input, "protocol: easyconnect", "protocol: topsec", 1))); err == nil {
		t.Fatal("unsupported gateway")
	}
	for _, invalid := range []string{"listen: 0.0.0.0:1080", "listen: 127.0.0.1:0", "listen: 127.0.0.1:1080\nroutes: {'*.example:443': office}", "listen: 127.0.0.1:1080\nroutes: {'same.example:0': office}", "unknown: test"} {
		if _, err := LoadGatewaySettings(writeConfig(t, invalid)); err == nil {
			t.Error("accepted", invalid)
		}
	}
}

func TestUnifiedMixedProfiles(t *testing.T) {
	m := &Manager{}
	u := GatewaySettings{Listen: unifiedAddress(t)}
	v := GatewaySettings{Listen: u.Listen}
	a, b := testSession(t, m, "office"), testSession(t, m, "lab")
	first := Config{connectionState: connectionState{Username: "alice", unified: &u}, Protocol: "easyconnect", Mode: "unified_socks", Server: "https://vpn.example", unifiedID: "office"}
	second := Config{connectionState: connectionState{Username: "bob", ATrustDomain: "staff", unified: &v}, Protocol: "atrust", Mode: "unified_socks", Server: first.Server, unifiedID: "lab"}
	if err := a.joinUnified(&first); err != nil {
		t.Fatal(err)
	}
	if err := b.joinUnified(&second); err != nil {
		t.Fatal(err)
	}
	second.Username = "charlie"
	if b.joinUnified(&second) == nil {
		t.Fatal("silent account change")
	}
	h := a.hub
	d1, d2 := &mockGateway{}, &mockGateway{}
	stopA := h.publish(t.Context(), "office", d1, func(host string, p uint16) bool { return host == "app.example" && p == 80 || host == "10.2.0.7" })
	defer stopA()
	stopB := h.publish(t.Context(), "lab", d2, func(host string, p uint16) bool { return host == "app.example" && p == 443 || host == "10.2.0.7" })
	dial := func(target string, want bool) {
		t.Helper()
		c, err := h.DialContext(t.Context(), "tcp", target)
		if c != nil {
			c.Close()
		}
		if (err == nil) != want {
			t.Errorf("%s: %v", target, err)
		}
	}
	dial("app.example:80", true)
	dial("app.example:443", true)
	dial("app.example:81", false)
	dial("10.2.0.7:22", false)
	stopB()
	dial("10.2.0.7:22", false)
	dial("app.example:443", false)
	dial("app.example:80", true)
	if d1.calls.Load() != 2 || d2.calls.Load() != 1 {
		t.Fatal("mixed session authorization")
	}
}

func TestUnifiedFilenameAndLegacyRoutes(t *testing.T) {
	m := &Manager{}
	a, b := testSession(t, m, "one"), testSession(t, m, "two")
	const server = "https://vpn.example"
	u := GatewaySettings{Listen: unifiedAddress(t), Routes: map[string]string{"app.test:443": server, "other.test:443": "office.main"}}
	cfg := Config{profilePath: "dir/office.main.yaml", Server: server, connectionState: connectionState{Username: "alice", unified: &u}}
	if cfg.unifiedOwner() != "office.main" {
		t.Fatal(cfg.unifiedOwner())
	}
	if err := a.joinUnified(&cfg); err != nil {
		t.Fatal(err)
	}
	h := a.hub
	d := new(mockGateway)
	allow := func(string, uint16) bool { return true }
	defer h.publish(t.Context(), cfg.unifiedOwner(), d, allow)()
	check := func(target string, ok bool) {
		t.Helper()
		conn, err := h.DialContext(t.Context(), "tcp", target)
		if conn != nil {
			conn.Close()
		}
		if (err == nil) != ok {
			t.Fatalf("target %s: %v", target, err)
		}
	}
	check("app.test:443", true)
	cfg.profilePath = "dir/lab.yml"
	cfg.Username = "bob"
	if err := b.joinUnified(&cfg); err != nil {
		t.Fatal(err)
	}
	off := h.publish(t.Context(), cfg.unifiedOwner(), new(mockGateway), allow)
	check("app.test:443", false)
	check("other.test:443", true)
	off()
	check("app.test:443", false)
	if d.calls.Load() != 2 {
		t.Fatal(d.calls.Load())
	}
}
