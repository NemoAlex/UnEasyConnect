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
		t.Fatal("installing a policy before startup created a timer")
	}
	check := func(want ...string) {
		t.Helper()
		c.periodicSPA(t.Context())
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
	for _, tc := range []struct{ period, open, wantPeriod, wantOpen int64 }{
		{30, 90, 30, 90}, {89, 90, 89, 90}, {90, 90, 90, 90}, {120, 90, 120, 90},
		{60, 180, 60, 180}, {1200, 3600, 1200, 3600}, {1201, 3600, 60, 3600},
		{29, 180, 60, 180}, {0, 0, 60, 180}, {-1, 3600, 60, 180},
		{179, 89, 179, 180}, {180, 3601, 180, 180}, {180, 0, 60, 180},
		{math.MaxInt64, math.MaxInt64, 60, 180},
	} {
		var p spaKnockPlan
		p.setTiming(tc.period, tc.open)
		if p.interval != time.Duration(tc.wantPeriod)*time.Second || p.openTime != time.Duration(tc.wantOpen)*time.Second {
			t.Errorf("period=%d open=%d: got %s/%s, want %ds/%ds", tc.period, tc.open, p.interval, p.openTime, tc.wantPeriod, tc.wantOpen)
		}
	}
	var p spaKnockPlan
	p.setTiming(45, 150)
	p.setTiming(0, 3600)
	p.setTiming(60, -1)
	if p.interval != 45*time.Second || p.openTime != 150*time.Second {
		t.Fatal("incomplete time pair overwrote previous values")
	}
}

func TestSPAVerifiedPolicyRejectsInvalidUpdates(t *testing.T) {
	c, _ := spaPolicyFixture(t)
	p := verifiedSPAPolicy{session: c.session, proxyAddresses: []string{"Proxy.Example", "proxy.example:441"}, periodTimeSecs: 45, durationTimeSecs: 180}
	if err := c.applyVerifiedSPAPolicy(p); err != nil {
		t.Fatal(err)
	}
	if err := c.restartSPAKnocks(t.Context()); err != nil {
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
		reject(verifiedSPAPolicy{session: c.session, proxyAddresses: []string{addr}, periodTimeSecs: 120})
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
			if err := c.restartSPAKnocks(t.Context()); err != nil {
				t.Fatal(err)
			}
			if len(rec.take()) == 0 {
				t.Fatal("no immediate knock")
			}
			return c.SPATicks()
		}
		timer := update(30, "192.0.2.4")
		time.Sleep(15 * time.Second)
		if next := c.SPATicks(); next != timer {
			t.Fatal("polling reset the timer")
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
		// The default interval also uses a dedicated timer.
		timer = update(60, "192.0.2.4")
		tick(timer, time.Minute)
		rec.take()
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

type delayedSPAKnock struct{ *spaPeriodRecorder }

func (d delayedSPAKnock) KnockContext(ctx context.Context, address string) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(2 * time.Second):
	}
	return d.spaPeriodRecorder.KnockContext(ctx, address)
}

func TestSPARoundTimeoutAndCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, rec := spaPolicyFixture(t)
		c.spaWeb = new(spaWebAccess)
		key := webEndpoint{"portal.test", 443}
		c.spaPlan.tpApps = []spaWebApp{{webEndpoint: key, signed: true}}
		c.d.spa = delayedSPAKnock{rec}
		if err := c.restartSPAKnocks(t.Context()); err != nil {
			t.Fatal(err)
		}
		tick := c.SPATicks()
		if _, _, ok := c.spaWeb.match(key.host, key.port); !ok || tick == nil {
			t.Fatal("a local knock timeout stopped the session")
		}
		<-tick
		if c.spaPlan.missedKnock(time.Now()) {
			t.Fatal("a normal tick was mistaken for a wake event")
		}
		ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
		defer cancel()
		c.KnockSPA(ctx, tick)
		if ctx.Err() == nil || c.SPATicks() != nil || c.spaWeb.current.Load() != nil {
			t.Fatal("cancellation during UDP left a timer or web authorization")
		}
	})
}

func TestSPATimerCountsFromRoundCompletion(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, rec := spaPolicyFixture(t)
		c.opts.Timeout = 5 * time.Second
		c.d.spa = delayedSPAKnock{rec}
		c.spaPlan.setTiming(89, 90)
		start := time.Now()
		if err := c.restartSPAKnocks(t.Context()); err != nil {
			t.Fatal(err)
		}
		for round := 1; round <= 2; round++ {
			if len(rec.take()) != 2 {
				t.Fatal("expected a gateway and a node knock")
			}
			tick := c.SPATicks()
			select {
			case <-tick:
				if elapsed := time.Since(start); elapsed != time.Duration(round)*91*time.Second {
					t.Fatalf("round %d fired after %v", round, elapsed)
				}
				c.KnockSPA(t.Context(), tick)
			case <-time.After(90 * time.Second):
				t.Fatal("no next round")
			}
		}
	})
}
