package client

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"uneasyconnect/internal/diagnostic"
	"uneasyconnect/internal/systemtun"
)

func testSession(t *testing.T, m *Manager, name string) *session {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	s, err := m.acquire(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.release)
	return s
}

func TestSessionOwnership(t *testing.T) {
	var m Manager
	a, b := testSession(t, &m, "one"), testSession(t, &m, "two")
	if _, err := m.acquire(a.label); err == nil {
		t.Fatal("duplicate allowed")
	}
	ip := netip.MustParseAddr
	plan := func(route string) systemtun.Plan {
		return systemtun.Plan{Routes: []netip.Prefix{netip.MustParsePrefix(route)}}
	}
	if err := a.protect(ip("10.1.0.2")); err != nil {
		t.Fatal(err)
	}
	if err := b.reserve(ip("192.168.0.1"), plan("10.1.0.0/16")); err == nil {
		t.Fatal("stole gateway")
	}
	if err := a.reserve(ip("192.168.0.2"), plan("10.2.0.0/16")); err != nil {
		t.Fatal(err)
	}
	if err := b.protect(ip("10.2.0.7")); err == nil || retrySession(err) {
		t.Fatal("routed gateway accepted")
	}
	if err := b.reserve(ip("192.168.0.1"), plan("10.3.0.0/16")); err != nil {
		t.Fatal(err)
	}
	if err := b.reserve(ip("192.168.0.1"), plan("10.2.0.0/24")); err == nil {
		t.Fatal("bad reconnect plan")
	}
	calls := 0
	add := func(string, netip.Addr) error { calls++; return nil }
	if err := a.addRoute("test", ip("10.3.0.1"), add); err == nil {
		t.Fatal("lost previous claim")
	}
	if err := a.addRoute("test", ip("10.4.0.1"), add); err != nil {
		t.Fatal(err)
	}
	if err := b.addRoute("test", ip("10.4.0.1"), add); err == nil || calls != 1 {
		t.Fatal("conflicting dynamic route installed")
	}
	if err := b.reserve(ip("192.168.0.1"), plan("10.4.0.0/16")); err == nil {
		t.Fatal("stole dynamic route")
	}
	a.release()
	if err := b.reserve(ip("192.168.0.1"), plan("10.4.0.0/16")); err != nil {
		t.Fatal(err)
	}
}

func TestSimultaneousSOCKS(t *testing.T) {
	var m Manager
	start := func(s *session) (string, func()) {
		ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
		t.Cleanup(cancel)
		cfg := &Config{connectionState: connectionState{session: s, Listen: "127.0.0.1:0"}, Mode: "socks", Timeout: "2s"}
		client := &reconnectClient{ip: netip.MustParseAddr("10.1.1.1"), packets: &reconnectPackets{closed: make(chan struct{})}}
		ready := make(chan string, 1)
		done := make(chan error, 1)
		go func() {
			done <- (outboundPath{}).runClientSession(ctx, cfg, client, io.Discard, false, func() { ready <- cfg.Listen })
		}()
		select {
		case addr := <-ready:
			return addr, func() {
				cancel()
				if err := <-done; err != nil {
					t.Fatal(err)
				}
			}
		case err := <-done:
			t.Fatalf("start failed: %v", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		return "", nil
	}
	a, b := testSession(t, &m, "one"), testSession(t, &m, "two")
	first, stop1 := start(a)
	second, stop2 := start(b)
	if first == second {
		t.Fatal("listeners share a port")
	}
	// The SSH startup probe has a very short polling deadline. Check each
	// listener directly so a slow greeting is distinguishable from a bind error.
	greet := func(addr string) {
		t.Helper()
		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if err = conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err = conn.Write([]byte{5, 1, 0}); err != nil {
			t.Fatal(err)
		}
		var reply [2]byte
		if _, err = io.ReadFull(conn, reply[:]); err != nil {
			t.Fatalf("SOCKS greeting %s: %v", addr, err)
		}
		if reply != [2]byte{5, 0} {
			t.Fatalf("SOCKS greeting %s: %v", addr, reply)
		}
	}
	greet(first)
	greet(second)
	stop1()
	ln, err := net.Listen("tcp", first)
	if err != nil {
		t.Fatalf("first listener was not released: %v", err)
	}
	ln.Close()
	greet(second)
	if err := b.reserveListener(first); err == nil {
		t.Fatal("stole reconnect port")
	}
	stop2()
}

func TestMultipleConfigFlags(t *testing.T) {
	var log bytes.Buffer
	paths := []string{"-config", filepath.Join(t.TempDir(), "a.yaml"), "-config", filepath.Join(t.TempDir(), "b.yaml")}
	if err := Run(t.Context(), paths, &log); err == nil || !strings.Contains(log.String(), "[a.yaml]") || !strings.Contains(log.String(), "[b.yaml]") {
		t.Fatal(err, log.String())
	}
	if err := Run(t.Context(), append([]string{"debug", "routes"}, paths...), &log); err == nil || !strings.Contains(err.Error(), "exactly one") {
		t.Fatal(err)
	}
}

func TestParallelReservations(t *testing.T) {
	var m Manager
	a, b := testSession(t, &m, "one"), testSession(t, &m, "two")
	results := make(chan error, 2)
	for i, s := range []*session{a, b} {
		go func() {
			results <- s.reserve(netip.AddrFrom4([4]byte{192, 168, 0, byte(i + 1)}), systemtun.Plan{Routes: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}})
		}()
	}
	if (<-results == nil) == (<-results == nil) {
		t.Fatal("expected exactly one winner")
	}
}

// Two local gateways deliberately hold authentication open. A bad third
// configuration must neither prevent the requests nor cancel their contexts.
func TestCLIParallelLogin(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	arrived := make(chan int, 4)
	args := []string{"-config", filepath.Join(t.TempDir(), "missing.yaml")}
	for i := range 2 {
		gateway := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case arrived <- i:
			case <-ctx.Done():
			}
			<-ctx.Done()
		}))
		defer gateway.Close()
		cfg := strings.Replace(minimalConfig, "https://vpn.example.com:10443", gateway.URL, 1)
		cfg = strings.Replace(cfg, "mode: tun", "mode: socks\n  socks_listen: 127.0.0.1:0\nconnection:\n  tls: {verify: false}", 1)
		args = append(args, "-config", writeConfig(t, cfg))
	}
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- Run(ctx, args, io.Discard) }()
	seen := map[int]bool{}
	for len(seen) < 2 {
		select {
		case i := <-arrived:
			seen[i] = true
		case err := <-done:
			t.Fatal("early return", err)
		case <-ctx.Done():
			t.Fatal("logins did not overlap", seen)
		}
	}
	cancel()
	if err := <-done; err == nil || !strings.Contains(err.Error(), "missing.yaml") {
		t.Fatal("missing error", err)
	}
}

func TestReconnectGatewayChange(t *testing.T) {
	var m Manager
	a, b := testSession(t, &m, "a"), testSession(t, &m, "b")
	oldGateway := netip.MustParseAddr("192.0.2.5")
	newGateway := netip.MustParseAddr("10.1.1.1")
	vip := netip.MustParseAddr("192.0.2.20")
	if err := a.protect(oldGateway); err != nil {
		t.Fatal(err)
	}
	if err := a.reserve(vip, systemtun.Plan{Routes: []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16")}}); err != nil {
		t.Fatal(err)
	}
	if err := a.protect(newGateway); err == nil {
		t.Fatal("active route allowed a gateway loop")
	}
	a.beginRetry()
	if err := b.protect(newGateway); err == nil {
		t.Fatal("peer ignored retry reservation")
	}
	if err := a.protect(newGateway); err != nil {
		t.Fatal(err)
	}
	if err := a.reserve(vip, systemtun.Plan{Routes: []netip.Prefix{netip.PrefixFrom(oldGateway, 32)}}); err != nil {
		t.Fatal(err)
	}
	if err := a.protect(oldGateway); err == nil {
		t.Fatal("replacement route did not guard outbound traffic")
	}
}

func TestTUNAuthorizationScope(t *testing.T) {
	attempts := 0
	denied := errors.New("denied")
	m := Manager{AcquireTUN: func(context.Context) (systemtun.Backend, func(), error) {
		attempts++
		return nil, nil, denied
	}}
	path := writeConfig(t, minimalConfig)
	var lines []string
	report := diagnostic.WithSink(t.Context(), func(line string) { lines = append(lines, line) })
	if err := m.Connect(report, path, io.Discard, nil); err != denied || attempts != 1 || len(m.sessions) != 0 {
		t.Fatal("TUN should stop before login and release reservations", err)
	}
	if len(lines) == 0 || !strings.Contains(lines[0], "protocol=easyconnect") {
		t.Fatal(lines)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	socks := writeConfig(t, strings.Replace(minimalConfig, "mode: tun", "mode: socks\n  socks_listen: 127.0.0.1:0", 1))
	if err := m.Connect(ctx, socks, io.Discard, nil); err != nil || attempts != 1 {
		t.Fatal("SOCKS must not request elevation", err)
	}
}

func TestTunnelUpdates(t *testing.T) {
	var m Manager
	s := testSession(t, &m, "tun")
	var updates []TunnelInfo
	m.OnTunnel = func(path string, info TunnelInfo) {
		if path != s.label || info.Interface != "utun9" {
			t.Fatal("wrong tunnel")
		}
		updates = append(updates, info)
	}
	ip := netip.MustParseAddr
	if err := s.reserve(ip("10.1.0.2"), systemtun.Plan{Routes: []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16")}}); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	s.reportTunnel("utun9")
	m.mu.Unlock()
	if err := s.addRoute("utun9", ip("10.2.0.1"), func(string, netip.Addr) error { return errors.New("failed") }); err == nil {
		t.Fatal("expected failure")
	}
	if err := s.addRoute("utun9", ip("10.3.0.1"), func(string, netip.Addr) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if len(updates) != 2 || len(updates[0].Routes) != 1 || len(updates[1].Routes) != 2 || updates[1].Routes[1].String() != "10.3.0.1/32" {
		t.Fatal(updates)
	}
}

func TestGlobalPlanExcludesConnectedEndpoint(t *testing.T) {
	s := testSession(t, new(Manager), "global")
	actual := netip.MustParseAddr("192.0.2.4")
	if err := s.protect(actual); err != nil {
		t.Fatal(err)
	}
	p, err := s.excludeEndpoints(systemtun.Plan{Routes: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, Exclude: []netip.Addr{netip.MustParseAddr("192.0.2.5")}})
	if err != nil || p.Contains(actual) || p.Contains(netip.MustParseAddr("192.0.2.5")) || !p.Contains(netip.MustParseAddr("192.0.2.6")) {
		t.Fatal(p, err)
	}
	if err := s.reserve(netip.MustParseAddr("10.1.1.1"), p); err != nil {
		t.Fatal(err)
	}
}
