package client

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"uneasyconnect/internal/protocol"
	"uneasyconnect/internal/socks5"
	"uneasyconnect/internal/systemtun"
)

func TestOfflineSPAConflict(t *testing.T) {
	live := true
	h := &unifiedHub{online: map[string]*unifiedPeer{}, snapshots: map[string]unifiedRank{}}
	d1, d2 := new(mockGateway), new(mockGateway)
	scope := func(host string, p uint16) bool { return host == "shared.example" && p == 443 }
	matchA := func(host string, p uint16) bool { return live && scope(host, p) }
	if !matchA("shared.example", 443) {
		t.Fatal("fixture")
	}
	offA := h.publishWithScope(t.Context(), "A", d1, matchA, scope)
	defer h.publish(t.Context(), "B", d2, func(host string, p uint16) bool { return host == "shared.example" && p == 443 })()
	dial := func(state string) {
		conn, err := h.DialContext(t.Context(), "tcp", "shared.example:443")
		if conn != nil {
			conn.Close()
		}
		t.Logf("%s: A snapshot=%d, B dial count=%d, err=%v", state, h.snapshots["A"]("shared.example", 443), d2.calls.Load(), err)
		if !errors.Is(err, socks5.ErrDenied) {
			t.Errorf("conflict should stay blocked: %s", state)
		}
	}
	dial("online")
	offA()
	dial("unpublished")
	live = false
	dial("A closed")
	if d2.calls.Load() != 0 {
		t.Fatal("dialed a peer without an explicit route")
	}
	defer h.publish(t.Context(), "A", d1, func(string, uint16) bool { return false })()
	conn, err := h.DialContext(t.Context(), "tcp", "shared.example:443")
	if conn != nil {
		conn.Close()
	}
	if err != nil || d2.calls.Load() != 1 {
		t.Fatalf("scope not replaced on reconnect: %v", err)
	}
}

func TestRouteDoesNotBlockUnrelatedSession(t *testing.T) {
	m := new(Manager)
	a, b := testSession(t, m, "A"), testSession(t, m, "B")
	entered, finish := make(chan struct{}), make(chan struct{})
	result := make(chan error, 1)
	go func() {
		result <- a.addRoute("fake", netip.MustParseAddr("10.4.1.2"), func(string, netip.Addr) error { close(entered); <-finish; return nil })
	}()
	<-entered
	ready := make(chan error, 1)
	start := time.Now()
	go func() { ready <- b.protect(netip.MustParseAddr("192.0.2.9")) }()
	select {
	case e := <-ready:
		if e != nil {
			t.Error(e)
		}
		if err := b.protect(netip.MustParseAddr("10.4.1.2")); err == nil {
			t.Error("pending IP escaped reservation")
		}
		close(finish)
	case <-time.After(2 * time.Second):
		close(finish)
		e := <-ready
		t.Errorf("B blocked on unrelated A route for %v, after release: %v", time.Since(start), e)
	}
	if err := <-result; err != nil {
		t.Fatal(err)
	}
}

func TestInactiveSource(t *testing.T) {
	t.Setenv("UEC_REVIEW_MODE", "unified_socks")
	t.Setenv("UEC_REVIEW_LISTEN", "")
	for _, mode := range []string{"unified_socks", "{env: UEC_REVIEW_MODE}", "tun"} {
		s := strings.Replace(minimalConfig, "mode: tun", "mode: "+mode+"\n  socks_listen: {env: UEC_REVIEW_LISTEN}", 1)
		c, err := loadConfig(writeConfig(t, s))
		t.Logf("mode=%s normalized=%s err=%v", mode, c.Mode, err)
		if err != nil {
			t.Error("unused listener should not be resolved")
		}
	}
}

func TestStaticValidationWithSources(t *testing.T) {
	t.Setenv("UEC_REVIEW_TIMEOUT", "15s")
	for _, ext := range []bool{false, true} {
		var f ProfileFile
		f.VPN.Protocol = "atrust"
		f.VPN.Server = "https://vpn.example"
		f.VPN.ATrust = &ATrustOptions{LoginMethod: "cas"}
		f.Network.Mode = "unified_socks"
		f.Connection.Timeout = "15s"
		if ext {
			f.Sources = Sources{"connection.timeout": ValueSource{Env: "UEC_REVIEW_TIMEOUT"}}
		}
		path := t.TempDir() + "/saved.yaml"
		err := f.Save(path)
		t.Logf("external timeout=%t: Save: %v", ext, err)
		if err == nil {
			_, loadErr := loadConfig(path)
			t.Errorf("invalid mode combination saved. Runtime: %v", loadErr)
		}
	}
}

func TestDynamicRouteReleaseAndRetry(t *testing.T) {
	m := new(Manager)
	a, b := testSession(t, m, "A"), testSession(t, m, "B")
	ip := netip.MustParseAddr("10.4.1.2")
	fail := func(string, netip.Addr) error { return errors.New("failed") }
	ok := func(string, netip.Addr) error { return nil }
	if a.addRoute("fake", ip, fail) == nil || len(a.pending) > 0 {
		t.Fatal("failed addition not rolled back")
	}
	if err := a.addRoute("fake", ip, ok); err != nil {
		t.Fatal(err)
	}
	if a.changeRoute("fake", ip, false, fail) == nil || b.protect(ip) == nil {
		t.Fatal("failed removal released the reservation")
	}
	if err := a.changeRoute("fake", ip, false, ok); err != nil {
		t.Fatal(err)
	}
	if err := b.protect(ip); err != nil {
		t.Fatal(err)
	}
	stale := netip.MustParseAddr("10.4.1.3")
	if a.addRoute("fake", stale, func(string, netip.Addr) error { a.beginRetry(); return nil }) == nil || a.plan.Contains(stale) {
		t.Fatal("stale update committed")
	}
}

func TestInactiveCommandsAreNotAuthorized(t *testing.T) {
	// A per-profile route preview does not join either shared ingress.
	preview := writeConfig(t, strings.Replace(minimalConfig, "mode: tun", "mode: tun\n  unified_id: {command: [unused-identity]}", 1))
	if _, err := loadRuntime(t.Context(), preview, "routes", "", false, func(context.Context, string, string) bool {
		t.Fatal("route preview requested an unused profile identity")
		return false
	}); err != nil {
		t.Fatal(err)
	}
	t.Setenv("UEC_MODE", "unified_socks")
	t.Setenv("UEC_TRANSPORT", "direct")
	t.Setenv("UEC_DNS", "disabled")
	path := writeConfig(t, strings.Replace(minimalConfig, "mode: tun", `mode: {env: UEC_MODE}
  socks_listen: {command: [unused-listener]}
  routes:
    mode: auto
    include: {command: [unused-include]}
  dns:
    mode: {env: UEC_DNS}
    domains: {command: [unused-domains]}
    servers: {command: [unused-servers]}
connection:
  transport: {env: UEC_TRANSPORT}
  proxy_url: {command: [unused-proxy]}
  ssh:
    host: {command: [unused-ssh]}`, 1))
	confirm := func(_ context.Context, _ string, message string) bool {
		if strings.Contains(message, "unused-") {
			t.Fatalf("requested inactive command: %s", message)
		}
		return true
	}
	for _, task := range []string{"", "probe", "resources", "login", "check"} {
		cfg, err := loadRuntime(t.Context(), path, task, "https://target.example", false, confirm)
		if err != nil {
			t.Fatalf("%s: %v", task, err)
		}
		if task == "" && cfg.Mode != "unified_socks" {
			t.Fatal(cfg.Mode)
		}
		if task != "" && cfg.resolved["network.mode"] != "" {
			t.Fatal("diagnostic resolved access mode")
		}
	}
	t.Setenv("UEC_MODE", "socks")
	if _, err := loadRuntime(t.Context(), path, "", "", false, func(_ context.Context, _ string, message string) bool {
		return !strings.Contains(message, "unused-listener")
	}); err == nil || !strings.Contains(err.Error(), "取消") {
		t.Fatal("active command was not gated", err)
	}
}

type expiringPolicy struct {
	protocol.RoutePolicy
	ip      netip.Addr
	add     func(netip.Addr) error
	expired atomic.Bool
}

func (p *expiringPolicy) SetRouteHandler(add func(netip.Addr) error) { p.add = add }
func (p *expiringPolicy) ExpireRoutes(_ time.Time, remove func(netip.Addr) error) {
	p.expired.Store(remove(p.ip) == nil)
}

func TestSweepDynamicRoutes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := new(Manager)
		a, b := testSession(t, m, "A"), testSession(t, m, "B")
		ip := netip.MustParseAddr("10.4.1.2")
		static := netip.MustParseAddr("10.4.1.3")
		plan := systemtun.Plan{Routes: []netip.Prefix{netip.PrefixFrom(static, 32)}}
		if err := a.reserve(netip.MustParseAddr("192.0.2.8"), plan); err != nil {
			t.Fatal(err)
		}
		var adds, removes int
		runtime := tunRuntime{
			addRoute: func(name string, ip netip.Addr) error {
				return a.addRoute(name, ip, func(string, netip.Addr) error { adds++; return nil })
			},
			removeRoute: func(name string, ip netip.Addr) error {
				return a.changeRoute(name, ip, false, func(string, netip.Addr) error { removes++; return nil })
			},
		}
		policy := &expiringPolicy{ip: ip}
		stop := runtime.trackRoutes(t.Context(), "fake", plan, policy)
		defer stop()
		for _, addr := range []netip.Addr{static, ip, ip} {
			if err := policy.add(addr); err != nil {
				t.Fatal(err)
			}
		}
		if b.protect(ip) == nil || adds != 1 {
			t.Fatal("dynamic route not reserved exactly once")
		}
		time.Sleep(1500 * time.Millisecond)
		synctest.Wait()
		if !policy.expired.Load() || removes != 1 || b.protect(ip) != nil || b.protect(static) == nil {
			t.Fatal("expiry did not release only the learned address")
		}
	})
}

func TestRollbackHoldsReservationUntilTeardown(t *testing.T) {
	for _, retry := range []bool{true, false} {
		m := new(Manager)
		a, b := testSession(t, m, "A"), testSession(t, m, "B")
		ip := netip.MustParseAddr("10.4.1.2")
		rollback := &systemtun.RouteRollbackError{Err: errors.New("rollback failed")}
		policy := &expiringPolicy{ip: ip}
		r := tunRuntime{addRoute: func(name string, dst netip.Addr) error {
			return a.addRoute(name, dst, func(string, netip.Addr) error { return rollback })
		}}
		stop := r.trackRoutes(t.Context(), "test", systemtun.Plan{}, policy)
		if !errors.Is(policy.add(ip), rollback) || policy.add(ip) == nil || policy.add(ip.Next()) == nil {
			t.Error("failed link accepted a new grant")
		}
		stop()
		if a.plan.Contains(ip) || a.dynamic[ip] || b.protect(ip) == nil || b.reserve(ip.Next(), systemtun.Plan{Routes: []netip.Prefix{netip.PrefixFrom(ip, 32)}}) == nil {
			t.Fatal("unverified address published or released early")
		}
		if retry {
			a.beginRetry()
		} else {
			a.release()
		}
		if err := b.protect(ip); err != nil {
			t.Fatal("stale reservation after cleanup", err)
		}
	}
}

func TestSweepRemovalOutcomes(t *testing.T) {
	for _, tc := range []string{"borrowed", "no-remover", "retry"} {
		t.Run(tc, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				m := new(Manager)
				a, b := testSession(t, m, "A"), testSession(t, m, "B")
				ip := netip.MustParseAddr("10.4.1.2")
				policy := &expiringPolicy{ip: ip}
				var attempts []time.Duration
				start := time.Now()
				r := tunRuntime{addRoute: func(n string, d netip.Addr) error {
					return a.addRoute(n, d, func(string, netip.Addr) error { return nil })
				}}
				if tc != "no-remover" {
					r.removeRoute = func(n string, d netip.Addr) error {
						return a.changeRoute(n, d, false, func(string, netip.Addr) error {
							attempts = append(attempts, time.Since(start))
							if tc == "borrowed" {
								return systemtun.ErrRouteNotOwned
							}
							if len(attempts) == 1 {
								return errors.New("busy")
							}
							return nil
						})
					}
				}
				stop := r.trackRoutes(t.Context(), "test", systemtun.Plan{}, policy)
				defer stop()
				if err := policy.add(ip); err != nil {
					t.Fatal(err)
				}
				time.Sleep(2 * time.Second)
				synctest.Wait()
				if b.protect(ip) == nil || policy.expired.Load() != (tc != "retry") {
					t.Fatal("wrong intermediate reservation or expiry")
				}
				time.Sleep(63 * time.Second)
				synctest.Wait()
				want := map[string]int{"borrowed": 1, "no-remover": 0, "retry": 2}[tc]
				if !policy.expired.Load() || len(attempts) != want || (b.protect(ip) == nil) != (tc == "retry") {
					t.Fatal("incorrect removal outcome", attempts)
				}
				if tc == "retry" && attempts[1]-attempts[0] != 30*time.Second {
					t.Fatal("incorrect backoff", attempts)
				}
			})
		})
	}
}
