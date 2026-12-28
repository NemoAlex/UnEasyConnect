package atrust

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	ref "uneasyconnect/internal/atrustref/client/atrust"
	"uneasyconnect/internal/easyconnect"
)

func TestSPAWebKnockOrderAndScope(t *testing.T) {
	c, _ := spaPolicyFixture(t)
	c.spaWeb = new(spaWebAccess)
	c.d.spaGateway = "vpn.example:8443"
	policy := verifiedSPAPolicy{session: c.session, proxyAddresses: []string{"VPN.EXAMPLE:441", "192.0.2.3:5441", "192.0.2.3:441", "proxy.example"},
		tpResources: []spaResource{
			{domain: "https://tp.example:9443", model: "TP-WEB-7", dnsProxy: true, enableWan: true, wan: []string{"192.0.2.3:1000"}, lan: []string{"192.0.2.5"}, tpWebAlias: []string{"https://alias.example"}},
			{domain: "https://bad.example", model: "L3VPN"},
			{domain: "https://blocked.example", model: "WEB", dnsProxy: true, enableWan: true, wan: []string{"169.254.169.254", "127.0.0.1"}},
		},
	}
	if err := c.applyVerifiedSPAPolicy(policy); err != nil {
		t.Fatal(err)
	}
	groups := map[string]ref.NodeGroup{"z": {WAN: []string{"192.0.2.2:5443"}, LAN: []string{"192.0.2.2:443"}}, "a": {WAN: []string{"192.0.2.2:1441"}}}
	const apps = `{"code":0,"data":{"appList":{"code":0,"data":{"appInfo":[{"apps":[
	  {"accessModel":"WEB","accessAddress":"https://portal.example:443/app?secret=private","nodeGroupId":"z","ext":{"dnsProxy":{"enable":1,"enableWan":1}}},
	  {"accessModel":"WEB","accessAddress":"https://VPN.example:9443"},
	  {"accessModel":"WEB","accessAddress":"https://unrelated.example"},
	  {"accessModel":"L3VPN","accessAddress":"https://proxy.example:9443"}
	]}],"config":{"nodeGroupConf":{"nodeGroupList":[{"id":"z"},{"id":"a"}]}}}}}}`
	c.spaPlan.setWebApps([]byte(apps), groups)
	c.updateSPAWeb(t.Context())
	r := c.spaWeb.current.Load()
	if r == nil {
		t.Fatal("no valid routes")
	}
	for _, tc := range []struct {
		host, addr string
		port       uint16
	}{
		{"VPN.EXAMPLE", "192.0.2.3:9443", 8443},
		{"proxy.example", "192.0.2.3:9443", 441},
		{"", "192.0.2.3:9443", 5441},
		{"", "192.0.2.2:9443", 5443},
		{"", "192.0.2.99:7443", 7443},
	} {
		if p := r.knockPort(tc.host, netip.MustParseAddrPort(tc.addr)); p != tc.port {
			t.Errorf("UDP port %d, want %d", p, tc.port)
		}
	}
	for _, tc := range []struct {
		host string
		port uint16
		ok   bool
	}{
		{"Portal.Example", 443, true}, {"portal.example", 80, false}, {"vpn.example", 9443, true},
		{"tp.example", 9443, true}, {"alias.example", 443, true}, {"tp.example", 443, false},
		{"proxy.example", 9443, false}, {"unrelated.example", 443, false}, {"blocked.example", 443, false}, {"bad.example", 443, false},
	} {
		if _, _, ok := c.spaWeb.match(tc.host, tc.port); ok != tc.ok {
			t.Error("unexpected resource scope", tc.host, tc.port)
		}
	}
	if !slices.Equal(r.apps[webEndpoint{"tp.example", 9443}], []netip.Addr{netip.MustParseAddr("192.0.2.3")}) {
		t.Fatal("disabled LAN included")
	}
	c.d.spaRouted = func(ip netip.Addr) bool { return ip.String() == "192.0.2.3" }
	c.updateSPAWeb(t.Context())
	if _, _, ok := c.spaWeb.match("tp.example", 9443); ok {
		t.Fatal("TUN route recursion")
	}
	c.spaPlan.setWebApps([]byte(`{"code":0,"data":{"appList":{"data":{"config":{"nodeGroupConf":{"nodeGroupList":[]}}}}}}`), map[string]ref.NodeGroup{})
	c.updateSPAWeb(t.Context())
	if _, _, ok := c.spaWeb.match("portal.example", 443); ok {
		t.Fatal("revoked node retained")
	}
	c.d.config = &tls.Config{InsecureSkipVerify: true}
	c.updateSPAWeb(t.Context())
	if c.spaWeb.current.Load() != nil {
		t.Fatal("unverified gateway authorized web dials")
	}
}

type spaWebTestDialer struct {
	*spaPeriodRecorder
	dial func(context.Context, netip.AddrPort) (net.Conn, error)
}

func (d spaWebTestDialer) DialResourceContext(ctx context.Context, dst netip.AddrPort, _ uint16) (net.Conn, error) {
	return d.dial(ctx, dst)
}

func TestSPAWebRefreshKeepsAuthorizedDials(t *testing.T) {
	c, rec := spaPolicyFixture(t)
	c.core = ref.NewClient(ref.ClientOptions{})
	c.spaWeb = new(spaWebAccess)
	match := c.TCPMatcher()
	key := webEndpoint{"internal.test", 443}
	first, second := netip.MustParseAddr("192.0.2.3"), netip.MustParseAddr("192.0.2.4")
	c.spaPlan.webApps = []spaWebApp{{webEndpoint: key, private: []netip.Addr{first, second}}}
	fast := second
	var probing bool
	var duringDial func()
	c.d.spa = spaWebTestDialer{rec, func(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
		if probing && !match(key.host, key.port) {
			t.Error("SOCKS lost an authorized route during a probe")
		}
		if dst.Addr() != fast {
			if !probing {
				t.Error("dial did not use the best line first")
			}
			return nil, context.DeadlineExceeded
		}
		left, right := net.Pipe()
		right.Close()
		if !probing && duringDial != nil {
			duringDial()
		}
		return left, nil
	}}
	refresh := func() {
		probing = true
		c.updateSPAWeb(t.Context())
		probing = false
	}
	dial := func(r *spaWebRoutes) {
		t.Helper()
		conn, err := c.spaWeb.dial(t.Context(), c.d, r, key)
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
	}
	refresh()
	r, _, ok := c.spaWeb.match(key.host, key.port)
	if !ok {
		t.Fatal("missing initial authorization")
	}
	dial(r)
	refresh()
	dial(r) // The match predates the second probe.
	duringDial = func() {
		fast = first
		c.spaPlan.webApps[0].private = []netip.Addr{second, first}
		refresh()
	}
	dial(r) // Reordering while the socket is connecting must not abort it.
	duringDial = nil
	dial(r) // Future connections see the new ranking.

	// Removing a line revokes even an in-flight match.
	duringDial = func() {
		c.spaPlan.webApps[0].private = []netip.Addr{first}
		refresh()
	}
	if conn, err := c.spaWeb.dial(t.Context(), c.d, r, key); err == nil {
		conn.Close()
		t.Fatal("stale authorization survived a policy change")
	}
}

func TestSPAWebStreamAndPrivateProbe(t *testing.T) {
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	tcp, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	port := uint16(tcp.Addr().(*net.TCPAddr).Port)
	c, err := New(easyconnect.Options{Server: "https://" + udp.LocalAddr().String(), Dialer: &net.Dialer{}, Timeout: time.Second}, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.EnableSPA(udp.LocalAddr().String(), "AbC1-xyZ2-XpQr"); err != nil {
		t.Fatal(err)
	}
	c.core = ref.NewClient(ref.ClientOptions{})
	c.spaPlan.setTPApps([]spaResource{{
		domain: "https://internal.test:" + strconv.Itoa(int(port)), model: "TP-WEB-7", dnsProxy: true, enableLan: true, lan: []string{"127.0.0.1:4441"},
	}})
	match := c.TCPMatcher()
	scope := c.TCPConflictMatcher()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	accept := func() {
		t.Helper()
		tcp.SetDeadline(time.Now().Add(time.Second))
		conn, err := tcp.Accept()
		if err != nil {
			t.Fatal("missing original TCP port", err)
		}
		conn.Close()
	}
	c.updateSPAWeb(ctx)
	accept()
	udp.SetReadDeadline(time.Now().Add(time.Second))
	if n, _, err := udp.ReadFrom(make([]byte, 2048)); err != nil || n == 0 {
		t.Fatal("missing separate UDP knock", err)
	}
	if !match("internal.test", port) || match("internal.test", port+1) || match("other.test", port) {
		t.Fatal("unified SOCKS grant mismatch")
	}
	dial := c.streamDial()
	lookup := func() (netip.Addr, error) { t.Fatal("private mapping fell through to DNS"); return netip.Addr{}, nil }
	conn, err := dial(ctx, "INTERNAL.TEST", int(port), false, lookup)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	accept()
	c.invalidateSession()
	if match("internal.test", port) {
		t.Fatal("grant retained after invalidation")
	}
	c.Close()
	if !scope("internal.test", port) || scope("internal.test", port+1) {
		t.Fatal("last advertised scope lost on close")
	}
}

func TestSPASignedWebDeliveryAndWithdrawal(t *testing.T) {
	var policy atomic.Value
	portal := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/passport/v1/public/spaConfig":
			w.Write(policy.Load().([]byte))
		case "/passport/v1/public/authConfig":
			fmt.Fprint(w, `{"code":0,"data":{"isLogin":1}}`)
		case "/controller/v1/user/clientResource":
			fmt.Fprint(w, `{"code":0,"data":{"appList":{"code":0,"data":{"appInfo":[{"apps":[{"accessModel":"WEB","accessAddress":"https://portal.test/"}]}]}}}}`)
		case "/passport/v1/user/logout":
			fmt.Fprint(w, `{"code":0}`)
		default:
			t.Error("unexpected controller request", r.URL.Path)
		}
	}))
	defer portal.Close()
	udp, err := net.ListenPacket("udp4", portal.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	tcp, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	port := uint16(tcp.Addr().(*net.TCPAddr).Port)
	body := fmt.Sprintf(`{"proxyAddresses":["127.0.0.1:5441"],"tpResource":[
		{"accessModel":"TP-WEB-7","domain":"https://signed.test:%d/","enableDNSProxy":true,"enableLan":false,"enableWan":true,"wan":["127.0.0.1:441"]}
	]}`, port)
	policy.Store(makeSignedSPAConfigBody(t, portal.Certificate().Raw, []byte(body)))
	roots := x509.NewCertPool()
	roots.AddCert(portal.Certificate())
	c, err := New(easyconnect.Options{Server: portal.URL, RootCAs: roots, Dialer: &net.Dialer{}, Timeout: 3 * time.Second}, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.EnableSPA(udp.LocalAddr().String(), "AbC1-xyZ2-XpQr"); err != nil {
		t.Fatal(err)
	}
	c.session = c.newSession(t.Context())
	c.session.Restore(c.device, "test", nil)
	c.login.SID = "test"
	if _, _, err := c.Applications(); err != nil {
		t.Fatal(err)
	}
	if err := c.StartOnline(t.Context()); err != nil {
		t.Fatal(err)
	}
	tcp.SetDeadline(time.Now().Add(time.Second))
	conn, err := tcp.Accept()
	if err != nil {
		t.Fatal("verified private DNS probe missing", err)
	}
	conn.Close()
	if _, _, ok := c.spaWeb.match("signed.test", port); !ok {
		t.Fatal("missing signed WEB resource")
	}
	// A successful HTTP heartbeat must survive a slow private DNS line,
	// including when it also has to restart the UDP schedule after sleep.
	rec := &spaPeriodRecorder{Dialer: c.d.spa}
	c.opts.Timeout = 500 * time.Millisecond
	var probes atomic.Int32
	c.d.spa = spaWebTestDialer{rec, func(ctx context.Context, _ netip.AddrPort) (net.Conn, error) {
		select {
		case <-time.After(600 * time.Millisecond):
			probes.Add(1)
		case <-ctx.Done():
			t.Error("HTTP deadline interrupted a private DNS probe", ctx.Err())
		}
		return nil, context.DeadlineExceeded
	}}
	for _, wake := range []bool{false, true} {
		tick := c.SPATicks()
		if wake {
			c.spaPlan.lastKnockUnixNano -= int64(2 * time.Minute)
		}
		if err := c.KeepAlive(t.Context()); err != nil {
			t.Fatal("slow probe broke a healthy session", err)
		}
		if next := c.SPATicks(); next == nil || (next != tick) != wake {
			t.Fatalf("unexpected SPA schedule after a slow probe, wake=%t", wake)
		}
		if _, _, ok := c.spaWeb.match("signed.test", port); !ok {
			t.Fatal("slow probe withdrew the resource")
		}
	}
	if probes.Load() != 2 {
		t.Fatal("expected a private DNS probe on both heartbeats")
	}
	c.core = ref.NewClient(ref.ClientOptions{})
	scope := c.TCPConflictMatcher()
	c.core = nil // This web-only session does not have an IP tunnel.
	if !scope("signed.test", port) {
		t.Fatal("missing advertised scope")
	}
	policy.Store(makeSignedSPAConfigBody(t, portal.Certificate().Raw, []byte(`{"proxyAddresses":[],"tpResource":[]}`)))
	if err := c.KeepAlive(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := c.spaWeb.match("signed.test", port); ok {
		t.Fatal("removed signed resource remained accessible")
	}
	if scope("signed.test", port) {
		t.Fatal("withdrawn scope retained")
	}
	c.Close()
	if _, _, err := c.Applications(); err == nil || c.spaPlan.webLoaded {
		t.Fatal("a closed session reloaded application grants")
	}
	if _, err := c.OpenTunnel(t.Context()); err == nil || c.core != nil {
		t.Fatal("a closed session started a tunnel")
	}
}
