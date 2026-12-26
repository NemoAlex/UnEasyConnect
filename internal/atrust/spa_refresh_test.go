package atrust

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ref "uneasyconnect/internal/atrustref/client/atrust"
	"uneasyconnect/internal/diagnostic"
	"uneasyconnect/internal/easyconnect"
)

type spaPeriodRecorder struct {
	easyconnect.Dialer
	mu      sync.Mutex
	targets []string
}

func (r *spaPeriodRecorder) KnockContext(_ context.Context, address string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.targets = append(r.targets, address)
	return nil
}

func (r *spaPeriodRecorder) take() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	targets := r.targets
	r.targets = nil
	slices.Sort(targets)
	return targets
}

func TestSPAPeriodicResourceUpdates(t *testing.T) {
	var reply atomic.Value
	var queries atomic.Int32
	var reportDisabled atomic.Bool
	portal := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/passport/v1/public/authConfig":
			fmt.Fprintf(w, `{"code":0,"data":{"isLogin":1,"udpSpa":{
				"enable":%t,"encryptedConf":"private-conf","sign":"private-signature",
				"proxyAddresses":["127.0.0.1:4441"],"periodTimeSecs":30}}}`, !reportDisabled.Load())
		case "/controller/v1/user/clientResource":
			queries.Add(1)
			switch body := reply.Load().(string); body {
			case "forbidden":
				http.Error(w, "private-error", http.StatusForbidden)
			case "revoked":
				http.SetCookie(w, &http.Cookie{Name: "sid", Path: "/", MaxAge: -1})
				fmt.Fprint(w, `{"code":0}`)
			default:
				http.SetCookie(w, &http.Cookie{Name: "sid", Value: "fresh-sid", Path: "/"})
				fmt.Fprint(w, body)
			}
		default:
			t.Error("unexpected request", r.URL.Path)
		}
	}))
	defer portal.Close()
	var diagnostics strings.Builder
	ctx := diagnostic.Start(diagnostic.WithSink(t.Context(), func(event string) { diagnostics.WriteString(event) }), "atrust")
	roots := x509.NewCertPool()
	roots.AddCert(portal.Certificate())
	c, err := New(easyconnect.Options{Server: portal.URL, Dialer: &net.Dialer{}, RootCAs: roots, Timeout: 2 * time.Second}, "", "device")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	gateway := portal.Listener.Addr().String()
	if err := c.EnableSPA(gateway, "AbC1-xyZ2-XpQr"); err != nil {
		t.Fatal(err)
	}
	rec := &spaPeriodRecorder{Dialer: c.d.spa}
	c.d.spa = rec
	c.session = c.newSession(ctx)
	c.session.Restore(c.device, "test", nil)
	c.core = ref.NewClient(ref.ClientOptions{})

	check := func(body string, wantErr error, nodes ...string) {
		t.Helper()
		reply.Store(body)
		if err := c.KeepAlive(ctx); !errors.Is(err, wantErr) {
			t.Fatal(err)
		}
		if wantErr == nil {
			nodes = append(nodes, gateway)
		}
		slices.Sort(nodes)
		if got := rec.take(); !slices.Equal(got, nodes) {
			t.Fatalf("knocks %v want %v", got, nodes)
		}
	}

	const first = "127.0.0.1:441"
	const next = "127.0.0.1:1441"
	snapshot := func(groups string) string {
		return fmt.Sprintf(`{"code":0,"data":{"appList":{"code":0,"data":{"config":{"nodeGroupConf":{"nodeGroupList":%s}},
			"appInfo":[{"apps":[{"accessAddress":"https://127.0.0.1:2441/"}]}] }},
			"certInfo":{"certificate":"private-cert"},
			"udpSpa":{"proxyAddresses":["127.0.0.1:3441"],"periodTimeSecs":30,"encryptedConf":"private-policy","sign":"invalid"}}}`, groups)
	}
	check(snapshot(`[{"id":"a","addressInfo":[{"type":"wan","address":"{{sdpcHost}}"},{"type":"lan","address":"[::ffff:127.0.0.1]:441"}]},
		{"id":"b","addressInfo":[{"type":"lan","address":"127.0.0.1:441"},{"type":"other","address":"127.0.0.1:2441"}]}]`), nil, first)
	if c.core.SID != "fresh-sid" {
		t.Fatal("lost SID rotation")
	}
	for _, invalid := range []string{
		`{"code":0,"data":{"appList":{"code":1}}}`,
		`{"code":0,"data":{"appList":{"code":0}}}`,
		`{"code":1,"message":"private-error"}`,
		snapshot("null"), snapshot(`[{"id":"a"}]`),
		snapshot(`[{"id":"a","addressInfo":[{"type":"other","address":"127.0.0.1:1441"}]}]`),
		snapshot(`[{"id":"a","addressInfo":[{"type":"wan","address":"127.0.0.1:1441"}]},{"id":"b","addressInfo":[{"type":"other","address":"127.0.0.1:2441"}]}]`),
		snapshot(`[{"id":"a","addressInfo":[{"type":"lan","address":"127.0.0.1:1441"},{"type":"wan","address":"node:99999"}]}]`),
		snapshot(`[{"id":"a","addressInfo":[{"type":"lan","address":"169.254.169.254:441"}]}]`),
	} {
		check(invalid, nil, first)
	}
	check(snapshot(`[{"id":"a","addressInfo":[{"type":"lan","address":"127.0.0.1:1441"}]}]`), nil, next)
	check(snapshot("[]"), nil)
	if len(c.d.nodeSnapshot()) != 0 {
		t.Fatal("empty snapshot did not revoke previous nodes")
	}
	if c.SPATicks() != nil || len(c.spaPlan.proxies) != 0 {
		t.Fatal("a resource response installed a separate SPA policy")
	}
	// Resource updates still replace tunnel nodes while the independent
	// schedule is active. They cannot change its proxies or its period.
	if err := c.applyVerifiedSPAPolicy(verifiedSPAPolicy{
		session: c.session, proxyAddresses: []string{"127.0.0.1:5441"}, periodTimeSecs: 120, durationTimeSecs: 180,
	}); err != nil {
		t.Fatal(err)
	}
	tick := c.SPATicks()
	reportDisabled.Store(true)
	reply.Store(snapshot(`[{"id":"a","addressInfo":[{"type":"wan","address":"127.0.0.1:1441"}]}]`))
	if err := c.KeepAlive(ctx); err != nil || len(rec.take()) != 0 || tick == nil || c.SPATicks() != tick {
		t.Fatal("resource refresh reset or fired the independent timer", err)
	}
	c.KnockSPA(ctx, tick)
	want := []string{gateway, next, "127.0.0.1:5441"}
	slices.Sort(want)
	if got := rec.take(); !slices.Equal(got, want) {
		t.Fatalf("got targets %v, want %v", got, want)
	}
	// Each denial is a separate simulated session. No periodic UDP follows.
	for _, denied := range []string{"forbidden", `{"code":10000004}`, `{"code":0,"data":{"appList":{"code":75500002}}}`, "revoked"} {
		c.session.Restore(c.device, "test", nil)
		check(denied, easyconnect.ErrSessionExpired)
		c.KnockSPA(ctx, tick)
		if c.SPATicks() != nil || len(rec.take()) != 0 || len(c.spaPlan.proxies) != 0 {
			t.Fatal("policy remained active after the session expired")
		}
	}
	c.Close()
	previous := queries.Load()
	if err := c.KeepAlive(ctx); err == nil || len(rec.take()) != 0 || queries.Load() != previous {
		t.Fatal("refresh after logout")
	}
	if !strings.Contains(diagnostics.String(), "policy=encrypted") || !strings.Contains(diagnostics.String(), "policy=reported_disabled") {
		t.Fatal("missing independent policy notice on refresh")
	}
	for _, secret := range []string{"fresh-sid", "private-policy", "private-cert", "private-conf", "private-signature", "private-error", "AbC1-xyZ2-XpQr"} {
		if strings.Contains(diagnostics.String(), secret) {
			t.Fatal("diagnostic leak")
		}
	}
}

func TestSPAPeriodicIgnoresTunnelDestinationsAndCancellation(t *testing.T) {
	rec := new(spaPeriodRecorder)
	c := &Client{d: &transport{spa: rec, spaGateway: "192.0.2.1:443", spaNodes: map[string]bool{
		"192.0.2.1:443": true, "192.0.2.2:441": true, "192.0.2.3:1441": true, "[2001:db8::1]:441": true,
	}, spaRouted: func(ip netip.Addr) bool { return ip == netip.MustParseAddr("192.0.2.2") }}}
	c.periodicSPA(t.Context())
	if got := rec.take(); !slices.Equal(got, []string{"192.0.2.1:443", "192.0.2.3:1441", "[2001:db8::1]:441"}) {
		t.Fatal(got)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	c.periodicSPA(ctx)
	if len(rec.take()) != 0 {
		t.Fatal("knocked after cancellation")
	}
}

func TestSPAPeriodicUDPWithoutTCP(t *testing.T) {
	// No TCP listener or tunnel probe. Both packets must come from one round
	// even when the portal and a tunnel group name the same endpoint.
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	addr := udp.LocalAddr().String()
	c, err := New(easyconnect.Options{Server: "https://" + addr, Dialer: &net.Dialer{}, Timeout: time.Second}, "", "device")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.EnableSPA(addr, "AbC1-xyZ2-XpQr"); err != nil {
		t.Fatal(err)
	}
	if err := c.d.ConfigureSPANodes(map[string]ref.NodeGroup{"g": {WAN: []string{addr}, LAN: []string{addr}}}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	c.periodicSPA(ctx)
	cancel()
	udp.SetReadDeadline(time.Now().Add(time.Second))
	for range 2 {
		if n, _, err := udp.ReadFrom(make([]byte, 2048)); err != nil || n == 0 {
			t.Fatal("missing UDP knock", err)
		}
	}
	c.periodicSPA(t.Context())
	udp.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, _, err := udp.ReadFrom(make([]byte, 2048)); err == nil {
		t.Fatal("duplicate packet within the throttle window")
	}
}
