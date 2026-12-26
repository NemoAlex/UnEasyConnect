package atrust

import (
	"context"
	"crypto/tls"
	"math"
	"net"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"uneasyconnect/internal/easyconnect"
)

// These fixtures start after the verification boundary. They are not
// controller signatures or test vectors for the vendor's cryptography.
func spaPolicyFixture(t *testing.T) (*Client, *spaPeriodRecorder) {
	t.Helper()
	rec := new(spaPeriodRecorder)
	c := &Client{
		host: "192.0.2.1", port: 443, opts: easyconnect.Options{Timeout: time.Second},
		d: &transport{spa: rec, spaGateway: "192.0.2.1:443", config: &tls.Config{},
			Dialer: &net.Dialer{}, spaNodes: map[string]bool{"192.0.2.2:441": true}},
	}
	c.session = c.newSession(t.Context())
	c.session.Restore("device", "test", nil)
	t.Cleanup(c.Close)
	return c, rec
}

func TestSPAVerifiedPolicyProxyScope(t *testing.T) {
	c, rec := spaPolicyFixture(t)
	policy := verifiedSPAPolicy{
		session: c.session, periodTimeSecs: 60, durationTimeSecs: 180,
		tpResources: []spaResource{{domain: "portal.example"}},
		proxyAddresses: []string{"192.0.2.1:443", "192.0.2.2",
			"192.0.2.3", "192.0.2.3:1441", "[::ffff:192.0.2.3]:441", "[2001:db8::5]"},
	}
	if err := c.applyVerifiedSPAPolicy(policy); err != nil {
		t.Fatal(err)
	}
	policy.proxyAddresses[0] = "192.0.2.99"
	if c.SPATicks() != nil {
		t.Fatal("default cadence created a second timer")
	}
	check := func(want ...string) {
		t.Helper()
		if err := c.refreshSPA(t.Context()); err != nil {
			t.Fatal(err)
		}
		if got := rec.take(); !slices.Equal(got, want) {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
	check("192.0.2.1:443", "192.0.2.2:441", "192.0.2.3:1441", "192.0.2.3:441", "[2001:db8::5]:441")
	if _, err := c.d.DialNodeContext(t.Context(), "tcp", "192.0.2.3:441", "192.0.2.3:441"); err == nil {
		t.Fatal("periodic proxy became a tunnel line")
	}
	c.d.spaRouted = func(ip netip.Addr) bool { return ip == netip.MustParseAddr("192.0.2.3") }
	check("192.0.2.1:443", "192.0.2.2:441", "[2001:db8::5]:441")
	if err := c.applyVerifiedSPAPolicy(verifiedSPAPolicy{session: c.session, proxyAddresses: []string{}}); err != nil {
		t.Fatal(err)
	}
	check("192.0.2.1:443", "192.0.2.2:441")
}

func TestSPAResourceProxyBinding(t *testing.T) {
	c, rec := spaPolicyFixture(t)
	c.d.spaNodes = nil
	p := verifiedSPAPolicy{session: c.session, proxyAddresses: []string{"192.0.2.4"}}
	for _, tc := range []struct {
		resource spaResource
		bound    bool
	}{
		{spaResource{}, false},
		{spaResource{domain: "app.example"}, true},
		{spaResource{subAddress: []string{"", "sub.example"}}, true},
		{spaResource{tpWebAlias: []string{"*.alias.example"}}, true},
		{spaResource{domain: "https://bad.example", subAddress: []string{"*", "127.0.0.1"}}, false},
	} {
		p.tpResources = []spaResource{tc.resource}
		if err := c.applyVerifiedSPAPolicy(p); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(c.spaPlan.periodicProxies(true), []string{"192.0.2.4:441"}) {
			t.Fatal("resource binding suppressed a desktop tunnel target")
		}
		c.periodicSPA(t.Context())
		want := []string{"192.0.2.1:443"}
		if tc.bound {
			want = append(want, "192.0.2.4:441")
		}
		if got := rec.take(); !slices.Equal(got, want) {
			t.Fatalf("web-only targets %v, want %v", got, want)
		}
	}
}

func TestSPAPolicyDurationAndInterval(t *testing.T) {
	for _, tc := range []struct{ period, open, want int64 }{
		{30, 90, 30}, {89, 90, 89}, {90, 90, 0}, {120, 90, 0},
		{60, 180, 0}, {1200, 3600, 1200}, {1201, 3600, 0},
		{29, 180, 0}, {0, 0, 0}, {-1, 3600, 0},
		// Out-of-range open times use the desktop default of 180 seconds.
		{179, 89, 179}, {180, 3601, 0}, {180, 0, 0},
		{math.MaxInt64, math.MaxInt64, 0},
	} {
		p := verifiedSPAPolicy{periodTimeSecs: tc.period, durationTimeSecs: tc.open}
		if got := p.knockInterval(); got != time.Duration(tc.want)*time.Second {
			t.Errorf("period=%d open=%d: got %v, want %ds", tc.period, tc.open, got, tc.want)
		}
	}
}

func TestSPAVerifiedPolicyRejectsInvalidUpdates(t *testing.T) {
	c, _ := spaPolicyFixture(t)
	p := verifiedSPAPolicy{session: c.session, proxyAddresses: []string{"Proxy.Example", "proxy.example:441"}, periodTimeSecs: 45}
	if err := c.applyVerifiedSPAPolicy(p); err != nil {
		t.Fatal(err)
	}
	timer := c.SPATicks()
	reject := func(in verifiedSPAPolicy) {
		t.Helper()
		if err := c.applyVerifiedSPAPolicy(in); err == nil || timer != c.SPATicks() ||
			!slices.Equal(c.spaPlan.proxies, []string{"proxy.example:441"}) {
			t.Fatal("accepted invalid update or partially replaced the live snapshot")
		}
	}
	for _, addr := range []string{"", "example.com:0", "example.com:65536", "foo:bad", "https://bad",
		"169.254.169.254", "127.0.0.1:441", "0.0.0.0", "[fe80::1%en0]", "[ff02::1]", "{{sdpcHost}}", "name@host"} {
		reject(verifiedSPAPolicy{session: c.session, proxyAddresses: []string{"192.0.2.5", addr}, periodTimeSecs: 120})
	}
	reject(verifiedSPAPolicy{session: c.session, periodTimeSecs: 120})
	other, _ := spaPolicyFixture(t)
	reject(verifiedSPAPolicy{session: other.session, proxyAddresses: []string{}, periodTimeSecs: 120})
	c.d.config.InsecureSkipVerify = true
	reject(p)
	c.d.config.InsecureSkipVerify = false
	c.Close()
	if err := c.applyVerifiedSPAPolicy(p); err == nil || c.SPATicks() != nil {
		t.Fatal("policy survived logout")
	}
	if err := other.applyVerifiedSPAPolicy(p); err == nil || other.SPATicks() != nil || len(other.spaPlan.proxies) != 0 {
		t.Fatal("reconnected session accepted the previous session's policy")
	}
}

func TestSPAVerifiedPolicyCadence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, rec := spaPolicyFixture(t)
		update := func(period int64, addresses ...string) <-chan time.Time {
			t.Helper()
			if err := c.applyVerifiedSPAPolicy(verifiedSPAPolicy{
				session: c.session, proxyAddresses: addresses, tpResources: []spaResource{{domain: "portal.example"}},
				periodTimeSecs: period, durationTimeSecs: 3600,
			}); err != nil {
				t.Fatal(err)
			}
			return c.SPATicks()
		}
		timer := update(30, "192.0.2.3")
		time.Sleep(15 * time.Second)
		if next := update(30, "192.0.2.4"); next != timer {
			t.Fatal("same period reset the timer")
		}
		if err := c.refreshSPA(t.Context()); err != nil || len(rec.take()) != 0 {
			t.Fatal("duplicate round on session heartbeat", err)
		}
		tick := func(ch <-chan time.Time, after time.Duration) {
			t.Helper()
			start := time.Now()
			select {
			case <-ch:
				if time.Since(start) != after {
					t.Fatalf("tick after %v, want %v", time.Since(start), after)
				}
				c.KnockSPA(t.Context(), ch)
			case <-time.After(after + time.Second):
				t.Fatal("missing SPA timer")
			}
		}
		tick(timer, 15*time.Second)
		want := []string{"192.0.2.1:443", "192.0.2.2:441", "192.0.2.4:441"}
		if got := rec.take(); !slices.Equal(got, want) {
			t.Fatal(got)
		}
		tick(timer, 30*time.Second)
		rec.take()
		next := update(1200, "192.0.2.5")
		c.KnockSPA(t.Context(), timer)
		if len(rec.take()) != 0 {
			t.Fatal("stale timer sent a packet")
		}
		tick(next, 1200*time.Second)
		rec.take()
		// Shortening the open time alone can invalidate the existing timer.
		if err := c.applyVerifiedSPAPolicy(verifiedSPAPolicy{
			session: c.session, proxyAddresses: []string{"192.0.2.5"}, periodTimeSecs: 1200, durationTimeSecs: 1200,
		}); err != nil || c.SPATicks() != nil {
			t.Fatal("failed to fall back to the desktop heartbeat", err)
		}
		c.KnockSPA(t.Context(), next)
		if len(rec.take()) != 0 {
			t.Fatal("stale timer sent after duration change")
		}
		for _, secs := range []int64{1201, 29, -1, 0, 60, math.MaxInt64} {
			if update(secs, "192.0.2.4") != nil {
				t.Fatalf("%d did not fall back to the session heartbeat", secs)
			}
		}
		timer = update(45, "192.0.2.4")
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		c.KnockSPA(ctx, timer)
		c.Close()
		time.Sleep(time.Minute)
		select {
		case <-timer:
			t.Fatal("timer ticked after logout")
		default:
		}
		c.KnockSPA(t.Context(), timer)
		if len(rec.take()) != 0 {
			t.Fatal("packet after cancellation or logout")
		}
	})
}
