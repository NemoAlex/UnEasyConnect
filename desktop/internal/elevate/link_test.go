package elevate

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"uneasyconnect/internal/systemtun"
)

func testPlan() systemtun.Plan {
	return systemtun.Plan{Routes: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}, Mappings: []string{"app.example.test"}, Exclude: []netip.Addr{netip.MustParseAddr("203.0.113.5")}}
}

type fakeLink struct {
	systemtun.PacketTunnel
	failures       chan error
	mapped, closed atomic.Bool
}

func (l *fakeLink) InterfaceName() string        { return "test0" }
func (l *fakeLink) Errors() <-chan error         { return l.failures }
func (l *fakeLink) Close() error                 { l.closed.Store(true); return l.PacketTunnel.Close() }
func (l *fakeLink) RemoveRoute(netip.Addr) error { return nil }
func (l *fakeLink) AddRoute(netip.Addr) error    { return nil }
func (l *fakeLink) MapDNS(netip.AddrPort) (func() error, error) {
	l.mapped.Store(true)
	return func() error { l.mapped.Store(false); return nil }, nil
}
func testTransport() (systemtun.PacketTunnel, *packets) {
	a, b := net.Pipe()
	b.SetDeadline(time.Now().Add(4 * time.Second))
	return &packets{Conn: a}, &packets{Conn: b}
}

func TestDeviceFailureReachesDesktop(t *testing.T) {
	failures := make(chan error, 1)
	pool := Pool{launch: func(context.Context) (net.Conn, error) {
		a, b := net.Pipe()
		go serve(b, func(_ netip.Addr, p systemtun.PacketTunnel, _ systemtun.Plan) (systemtun.Link, error) {
			return &fakeLink{PacketTunnel: p, failures: failures}, nil
		})
		return a, nil
	}}
	open, release, err := pool.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	tunnel, peer := testTransport()
	defer peer.Close()
	link, err := open(netip.MustParseAddr("192.0.2.2"), tunnel, testPlan())
	if err != nil {
		t.Fatal(err)
	}
	defer link.Close()
	failures <- errors.New("system TUN: device unavailable")
	select {
	case err := <-link.Errors():
		if err.Error() != "TUN 数据通道：system TUN: device unavailable" || errors.Is(err, io.EOF) {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("missing device error")
	}
}

func TestTemporaryHelper(t *testing.T) {
	var starts atomic.Int32
	stopped := make(chan struct{})
	devices := make(chan *fakeLink, 4)
	pool := Pool{launch: func(context.Context) (net.Conn, error) {
		starts.Add(1)
		a, b := net.Pipe()
		go func() {
			defer close(stopped)
			serve(b, func(ip netip.Addr, transport systemtun.PacketTunnel, plan systemtun.Plan) (systemtun.Link, error) {
				if len(plan.Mappings) != 1 {
					t.Error("lost mapping domains")
				}
				link := &fakeLink{PacketTunnel: transport}
				devices <- link
				return link, nil
			})
		}()
		return a, nil
	}}
	open, release, err := pool.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	second, release2, err := pool.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer release2()
	if starts.Load() != 1 {
		t.Fatal("duplicate authorization")
	}
	// Both directions, mapping DNS and runtime routes survive a reconnect.
	for _, start := range []systemtun.Backend{open, open, second} {
		transport, peer := testTransport()
		link, err := start(netip.MustParseAddr("192.0.2.2"), transport, testPlan())
		if err != nil {
			t.Fatal(err)
		}
		dev := <-devices
		packet := []byte{0x45, 0, 0, 20, 0, 0, 0, 0, 64, 1, 0, 0, 192, 0, 2, 2, 198, 51, 100, 1}
		if err = peer.WritePacket(packet); err != nil {
			t.Fatal(err)
		}
		got, err := dev.ReadPacket()
		if err != nil || !bytes.Equal(got, packet) {
			t.Fatal(err, got)
		}
		if err = dev.WritePacket(packet); err != nil {
			t.Fatal(err)
		}
		got, err = peer.ReadPacket()
		if err != nil || !bytes.Equal(got, packet) {
			t.Fatal(err, got)
		}
		if err = link.AddRoute(netip.MustParseAddr("203.0.113.5")); err == nil {
			t.Fatal("accepted excluded route")
		}
		if err = link.AddRoute(netip.MustParseAddr("203.0.113.6")); err != nil {
			t.Fatal(err)
		}
		ip := netip.MustParseAddr("203.0.113.6")
		if err = link.RemoveRoute(ip); err != nil {
			t.Fatal(err)
		}
		if err = link.RemoveRoute(ip); err == nil {
			t.Fatal("allowed removal of an unowned route")
		}
		if _, err = link.MapDNS(netip.MustParseAddrPort("203.0.113.1:53")); err == nil {
			t.Fatal("accepted remote resolver")
		}
		unmap, err := link.MapDNS(netip.MustParseAddrPort("127.0.0.1:5353"))
		if err != nil || !dev.mapped.Load() {
			t.Fatal(err)
		}
		if err = unmap(); err != nil || dev.mapped.Load() {
			t.Fatal(err)
		}
		if err = link.Close(); err != nil || !dev.closed.Load() {
			t.Fatal(err)
		}
		peer.Close()
	}
	release()
	select {
	case <-stopped:
		t.Fatal("second lease still active")
	default:
	}
	release2()
	select {
	case <-stopped:
	case <-time.After(3 * time.Second):
		t.Fatal("helper did not exit")
	}
}

func TestParentLoss(t *testing.T) {
	closed := make(chan struct{})
	devices := make(chan *fakeLink, 2)
	var parent net.Conn
	pool := Pool{launch: func(context.Context) (net.Conn, error) {
		a, b := net.Pipe()
		parent = a
		go func() {
			defer close(closed)
			serve(b, func(_ netip.Addr, p systemtun.PacketTunnel, _ systemtun.Plan) (systemtun.Link, error) {
				l := &fakeLink{PacketTunnel: p}
				devices <- l
				return l, nil
			})
		}()
		return a, nil
	}}
	open, release, err := pool.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	var wg sync.WaitGroup
	for _, ip := range []string{"192.0.2.2", "192.0.2.3"} {
		wg.Go(func() {
			tunnel, peer := testTransport()
			t.Cleanup(func() { peer.Close() })
			l, e := open(netip.MustParseAddr(ip), tunnel, testPlan())
			if e != nil {
				t.Error(e)
				return
			}
			t.Cleanup(func() { l.Close() })
			if _, e = l.MapDNS(netip.MustParseAddrPort("127.0.0.1:5555")); e != nil {
				t.Error(e)
			}
		})
	}
	wg.Wait()
	parent.Close()
	select {
	case <-closed:
	case <-time.After(4 * time.Second):
		t.Fatal("orphan helper")
	}
	if len(devices) != 2 {
		t.Fatal("lost session")
	}
	for range 2 {
		d := <-devices
		if d.mapped.Load() || !d.closed.Load() {
			t.Fatal("leaked mapping/device")
		}
	}
}

func TestAuthorizationFailure(t *testing.T) {
	denied := errors.New("denied")
	_, err := launchWith(t.Context(), func(context.Context, string, string, string, chan<- uint32) error { return denied })
	if !errors.Is(err, denied) {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	_, err = launchWith(ctx, func(context.Context, string, string, string, chan<- uint32) error { cancel(); return nil })
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
func TestRejectInvalidSetup(t *testing.T) {
	p := testPlan()
	r := request{Op: "open", IP: netip.MustParseAddr("192.0.2.1"), Plan: &p, Mappings: []string{"a\nb"}}
	if _, err := validatePlan(r); err == nil {
		t.Fatal("accepted invalid name")
	}
	r.Mappings = []string{".app.test"}
	if p, err := validatePlan(r); err != nil || p.Mappings[0] != ".app.test" {
		t.Fatal("lost suffix mapping", err)
	}
	r.Mappings = []string{"..app.test"}
	if _, err := validatePlan(r); err == nil {
		t.Fatal("accepted invalid suffix")
	}
	r.Mappings = nil
	p.Routes = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	if _, err := validatePlan(r); err == nil {
		t.Fatal("accepted default route")
	}
	if err := receive(bytes.NewReader([]byte{255, 255, 255, 255}), &r); err == nil || errors.Is(err, io.EOF) {
		t.Fatal("accepted oversized request")
	}
}

func TestConcurrentAuthorizationCancellation(t *testing.T) {
	started := make(chan struct{})
	pool := Pool{launch: func(ctx context.Context) (net.Conn, error) {
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	ctx, cancel := context.WithCancel(t.Context())
	result := make(chan error, 1)
	go func() { _, _, err := pool.Acquire(ctx); result <- err }()
	<-started
	other, stop := context.WithCancel(t.Context())
	defer stop()
	second := make(chan error, 1)
	go func() { _, _, err := pool.Acquire(other); second <- err }()
	for {
		pool.mu.Lock()
		n := pool.active.refs
		pool.mu.Unlock()
		if n == 2 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	if !errors.Is(<-result, context.Canceled) {
		t.Fatal("first caller not canceled")
	}
	select {
	case <-second:
		t.Fatal("other request canceled")
	default:
	}
	stop()
	if !errors.Is(<-second, context.Canceled) {
		t.Fatal("remaining request not canceled")
	}
	if pool.active != nil {
		t.Fatal("canceled authorization retained")
	}
}

func TestSetupErrorAcrossHelper(t *testing.T) {
	const message = "添加路由 198.51.100.0/24 失败"
	pool := Pool{launch: func(context.Context) (net.Conn, error) {
		a, b := net.Pipe()
		go serve(b, func(netip.Addr, systemtun.PacketTunnel, systemtun.Plan) (systemtun.Link, error) {
			return nil, &systemtun.SetupError{Stage: "route", Reason: "already_exists", Err: errors.New(message)}
		})
		return a, nil
	}}
	open, release, err := pool.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	_, err = open(netip.MustParseAddr("192.0.2.1"), nil, testPlan())
	if err == nil || err.Error() != "创建系统 TUN 失败："+message {
		t.Fatalf("lost local error: %v", err)
	}
	if got := systemtun.SetupDiagnostic(err); got != " stage=route reason=already_exists" {
		t.Fatalf("unexpected diagnostic: %q", got)
	}
}

type dynamicConflictLink struct{ *fakeLink }

func (l *dynamicConflictLink) AddRoute(ip netip.Addr) error {
	return &systemtun.SetupError{Stage: "route_verify", Prefix: netip.PrefixFrom(ip, 32), Reason: "interface_mismatch", Err: errors.New("sensitive.example")}
}

func TestRouteEventsAcrossHelper(t *testing.T) {
	for _, outcome := range []string{"success", "failure", "validation"} {
		t.Run(outcome, func(t *testing.T) {
			ip := netip.MustParseAddr("198.51.100.8")
			host := netip.PrefixFrom(ip, 32)
			skip := systemtun.RouteEvent{Prefix: host, Action: "skip", Reason: "other_tunnel", Source: "tunnel", Interface: "utun5"}
			fail := systemtun.RouteEvent{Prefix: netip.MustParsePrefix("192.0.2.0/24"), Action: "failed", Reason: "lookup_failed"}
			pool := Pool{launch: func(context.Context) (net.Conn, error) {
				a, b := net.Pipe()
				go serve(b, func(_ netip.Addr, transport systemtun.PacketTunnel, p systemtun.Plan) (systemtun.Link, error) {
					if outcome == "validation" || p.Report == nil || !slices.Contains(p.Optional, ip) {
						return nil, errors.New("unexpected open")
					}
					p.Report(skip)
					if outcome == "failure" {
						p.Report(fail)
						return nil, &systemtun.SetupError{Stage: "route_lookup", Prefix: fail.Prefix, Reason: fail.Reason, Err: errors.New("lookup failed")}
					}
					return &dynamicConflictLink{&fakeLink{PacketTunnel: transport}}, nil
				})
				return a, nil
			}}
			open, release, err := pool.Acquire(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			defer release()
			tunnel, peer := testTransport()
			defer tunnel.Close()
			defer peer.Close()
			var events []systemtun.RouteEvent
			p := systemtun.Plan{Routes: []netip.Prefix{host, fail.Prefix}, Optional: []netip.Addr{ip}, Report: func(e systemtun.RouteEvent) { events = append(events, e) }}
			if outcome == "validation" {
				p.Guarded, p.Exclude = []netip.Addr{ip}, []netip.Addr{ip}
			}
			link, err := open(netip.MustParseAddr("203.0.113.1"), tunnel, p)
			switch outcome {
			case "validation":
				if err == nil || len(events) != 1 || events[0].Reason != "excluded" {
					t.Fatal("missing validation failure event", events, err)
				}
			case "failure":
				if err == nil || !slices.Equal(events, []systemtun.RouteEvent{skip, fail}) || !strings.Contains(systemtun.SetupDiagnostic(err), "stage=route_lookup reason=lookup_failed prefix=192.0.2.0/24") {
					t.Fatal("lost failure events", events, err)
				}
			case "success":
				if err != nil || !slices.Equal(events, []systemtun.RouteEvent{skip}) {
					t.Fatal("lost skip", events, err)
				}
				defer link.Close()
				if err := link.AddRoute(ip); err == nil || err.Error() != "invalid dynamic TUN route" {
					t.Fatal("attempted to install skipped route", err)
				}
				err = link.AddRoute(netip.MustParseAddr("203.0.113.100"))
				if got := systemtun.SetupDiagnostic(err); got != " stage=route_verify reason=interface_mismatch prefix=203.0.113.100/32" {
					t.Fatalf("incorrect dynamic route metadata: %q", got)
				}
			}
		})
	}
}

type routeOutcomeLink struct{ *fakeLink }

func (l *routeOutcomeLink) AddRoute(ip netip.Addr) error {
	if ip == netip.MustParseAddr("203.0.113.7") {
		return &systemtun.RouteRollbackError{Err: &systemtun.SetupError{Stage: "route_verify", Reason: "lookup_failed", Prefix: netip.PrefixFrom(ip, 32), Err: errors.New("rollback failed")}}
	}
	return nil
}
func (l *routeOutcomeLink) RemoveRoute(netip.Addr) error { return systemtun.ErrRouteNotOwned }

func TestRouteOwnershipAcrossHelper(t *testing.T) {
	pool := Pool{launch: func(context.Context) (net.Conn, error) {
		a, b := net.Pipe()
		go serve(b, func(_ netip.Addr, p systemtun.PacketTunnel, _ systemtun.Plan) (systemtun.Link, error) {
			return &routeOutcomeLink{&fakeLink{PacketTunnel: p}}, nil
		})
		return a, nil
	}}
	open, release, err := pool.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	tunnel, peer := testTransport()
	defer peer.Close()
	link, err := open(netip.MustParseAddr("192.0.2.2"), tunnel, testPlan())
	if err != nil {
		t.Fatal(err)
	}
	defer link.Close()
	ip := netip.MustParseAddr("203.0.113.6")
	if err := link.AddRoute(ip); err != nil {
		t.Fatal(err)
	}
	if err := link.RemoveRoute(ip); !errors.Is(err, systemtun.ErrRouteNotOwned) {
		t.Fatal("lost ownership status", err)
	}
	err = link.AddRoute(ip.Next())
	var rollback *systemtun.RouteRollbackError
	var setup *systemtun.SetupError
	if !errors.As(err, &rollback) || !errors.As(err, &setup) || setup.Prefix.Addr() != ip.Next() {
		t.Fatal("lost rollback or setup detail", err)
	}
	if err := link.RemoveRoute(ip.Next()); err == nil || errors.Is(err, systemtun.ErrRouteNotOwned) {
		t.Fatal("unverified route marked active", err)
	}
}

type updatingLink struct {
	*fakeLink
	updates chan systemtun.Plan
}

func (l *updatingLink) Update(p systemtun.Plan) error {
	l.updates <- p
	p.Report(systemtun.RouteEvent{Action: "reuse", Reason: "owned", Prefix: p.Routes[0], Interface: "utun3"})
	return nil
}
func TestSharedLinkUpdates(t *testing.T) {
	updates := make(chan systemtun.Plan, 2)
	pool := Pool{launch: func(context.Context) (net.Conn, error) {
		a, b := net.Pipe()
		go serve(b, func(_ netip.Addr, p systemtun.PacketTunnel, _ systemtun.Plan) (systemtun.Link, error) {
			return &updatingLink{&fakeLink{PacketTunnel: p}, updates}, nil
		})
		return a, nil
	}}
	open, release, err := pool.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	transport, peer := testTransport()
	defer peer.Close()
	link, err := open(netip.MustParseAddr("192.0.2.2"), transport, testPlan())
	if err != nil {
		t.Fatal(err)
	}
	defer link.Close()
	l := link.(systemtun.UpdatableLink)
	p := testPlan()
	p.Mappings = []string{"malformed domain"}
	if err := l.Update(p); err == nil || len(updates) != 0 {
		t.Fatal("unsafe update crossed helper boundary")
	}
	p.Mappings = []string{".", "test.example"}
	p.Routes = append(p.Routes, netip.MustParsePrefix("10.20.0.0/16"))
	var events systemtun.RouteEvents
	p.Report = events.Record
	if err := l.Update(p); err != nil {
		t.Fatal(err)
	}
	got := <-updates
	if !got.Contains(netip.MustParseAddr("10.20.0.1")) || len(got.Mappings) != 2 || len(events.Events) != 1 {
		t.Fatal(got, events)
	}
}
