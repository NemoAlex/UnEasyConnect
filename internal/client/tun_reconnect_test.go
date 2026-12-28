package client

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"uneasyconnect/internal/easyconnect"
	"uneasyconnect/internal/protocol"
	"uneasyconnect/internal/systemtun"
)

func TestTUNReconnectRefreshesNetworkAndCleansBeforeLogin(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	generation := 0
	var events []string
	var oldDNS netip.AddrPort
	err := superviseSessions(ctx, true, io.Discard, func(ctx context.Context, _ bool, ready func()) error {
		generation++
		if generation > 2 {
			t.Fatal("unexpected extra login")
		}
		events = append(events, "login")
		route := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(generation), 0, 0}), 24)
		ip := netip.AddrFrom4([4]byte{10, byte(generation), 0, 2})
		dns := netip.AddrFrom4([4]byte{10, byte(generation), 0, 53})
		host := netip.AddrFrom4([4]byte{10, byte(generation), 0, 8})
		c := &reconnectClient{resources: easyconnect.Resources{Routes: []netip.Prefix{route}, DNS: []netip.Addr{dns}, Hosts: map[string][]netip.Addr{"app.internal": {host}}}}
		p, err := tunPlan(ctx, c, "auto", "auto", "internal", "", "https://192.0.2.1")
		if err != nil {
			t.Fatal(err)
		}
		ticks := make(chan time.Time, 1)
		runtime := tunRuntime{
			open: func(actual netip.Addr, _ systemtun.PacketTunnel, plan systemtun.Plan) (tunRuntimeSession, error) {
				if actual != ip || !reflect.DeepEqual(plan.DNS, []netip.Addr{dns}) || !reflect.DeepEqual(plan.Routes, []netip.Prefix{route}) {
					t.Fatal("stale network plan", actual, plan)
				}
				events = append(events, "routes+dns installed")
				return tunRuntimeSession{name: "fake", close: func() error { events = append(events, "routes+dns removed"); return nil }}, nil
			},
			hosts: func(ctx context.Context, client vpnClient, tunnel *protocol.Tunnel, name string, plan systemtun.Plan, manual map[string][]netip.Addr) (func() error, <-chan error, error) {
				hosts, _, err := prepareTUNHosts(plan, tunnel.IP, c.resources.Hosts, manual)
				if err != nil {
					t.Fatal(err)
				}
				if hosts["app.internal"][0] != host {
					t.Fatal("stale DNS mapping")
				}
				return startMappingDNS(ctx, hosts, nil, nil, func(address netip.AddrPort, domains []string) (func() error, error) {
					oldDNS = address
					events = append(events, "mapping installed")
					return func() error { events = append(events, "mapping removed"); return nil }, nil
				})
			}, keepalive: keepaliveTimer{ticks: ticks, request: c.KeepAlive},
		}
		return runTUNRuntime(ctx, c, &protocol.Tunnel{IP: ip}, p, nil, io.Discard, func() {
			ready()
			if generation == 1 {
				ticks <- time.Now()
			} else {
				cancel()
			}
		}, runtime)
	}, func(context.Context, time.Duration) error {
		conn, err := net.DialTimeout("tcp", oldDNS.String(), time.Second)
		if err == nil {
			conn.Close()
			t.Fatal("old DNS listener survived into retry")
		}
		if events[len(events)-1] != "routes+dns removed" {
			t.Fatal("network not cleaned before reauth", events)
		}
		return nil
	}, time.Now)
	want := []string{"login", "routes+dns installed", "mapping installed", "mapping removed", "routes+dns removed", "login", "routes+dns installed", "mapping installed", "mapping removed", "routes+dns removed"}
	if err != nil || !reflect.DeepEqual(events, want) {
		t.Fatalf("%v %v", events, err)
	}
}

func TestTUNCleanupOnSetupFailureAndCleanupFailureStopsReconnect(t *testing.T) {
	for _, setupFailure := range []bool{true, false} {
		calls, closed := 0, 0
		failure := errors.New("DNS cleanup failed")
		err := superviseSessions(context.Background(), true, io.Discard, func(ctx context.Context, _ bool, ready func()) error {
			calls++
			c := &reconnectClient{}
			ticks := make(chan time.Time, 1)
			ticks <- time.Now()
			runtime := tunRuntime{
				open: func(netip.Addr, systemtun.PacketTunnel, systemtun.Plan) (tunRuntimeSession, error) {
					return tunRuntimeSession{name: "fake", close: func() error { closed++; return failure }}, nil
				},
				hosts: func(context.Context, vpnClient, *protocol.Tunnel, string, systemtun.Plan, map[string][]netip.Addr) (func() error, <-chan error, error) {
					if setupFailure {
						return nil, nil, io.EOF
					}
					return func() error { return nil }, nil, nil
				}, keepalive: keepaliveTimer{ticks: ticks, request: c.KeepAlive},
			}
			return runTUNRuntime(ctx, c, &protocol.Tunnel{}, systemtun.Plan{}, nil, io.Discard, ready, runtime)
		}, func(context.Context, time.Duration) error { t.Fatal("retried after failed cleanup"); return nil }, time.Now)
		if calls != 1 || closed != 1 || !errors.Is(err, failure) {
			t.Fatalf("calls=%d closes=%d err=%v", calls, closed, err)
		}
	}
}

type dnsOnlyClient struct{ reconnectClient }

func (*dnsOnlyClient) Resources() (easyconnect.Resources, error) {
	return easyconnect.Resources{}, errors.New("unsupported ACL")
}
func (*dnsOnlyClient) AssignedDNS() ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("10.9.0.1")}, nil
}
func TestDNSIndependentOfAutomaticRoutes(t *testing.T) {
	c := new(dnsOnlyClient)
	plan := func(routes string) (systemtun.Plan, error) {
		return tunPlan(t.Context(), c, routes, "auto", "", "", "https://192.0.2.1")
	}
	p, err := plan("10.9.0.0/16")
	if err != nil || len(p.DNS) != 1 || p.DNS[0].String() != "10.9.0.1" {
		t.Fatal(p, err)
	}
	if _, err := plan("auto"); err == nil {
		t.Fatal("automatic routes must still validate ACL")
	}
	r, err := networkResources(c, false)
	if err != nil || !reflect.DeepEqual(r.DNS, p.DNS) {
		t.Fatal("SOCKS DNS", r, err)
	}
}

func TestTUNRouteSources(t *testing.T) {
	c := &reconnectClient{resources: easyconnect.Resources{
		Routes: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
		Bypass: []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16")},
		DNS:    []netip.Addr{netip.MustParseAddr("169.254.1.1"), netip.MustParseAddr("10.0.0.53")},
	}}
	for _, source := range []string{"auto", "10.0.0.0/8", "0.0.0.0/0"} {
		p, err := tunPlan(t.Context(), c, source, "auto", "", "10.2.0.0/16,10.3.0.1", "https://10.4.0.1")
		if err != nil {
			t.Fatal(err)
		}
		if p.Manual != (source != "auto") || len(p.DNS) != 1 || p.DNS[0].String() != "10.0.0.53" {
			t.Fatal(source, p)
		}
		for ip, want := range map[string]bool{
			"8.8.8.8": source != "10.0.0.0/8", "10.1.0.1": source != "auto", "10.2.0.1": false, "10.3.0.1": false, "10.4.0.1": false, "10.4.0.2": true,
			"0.1.2.3": false, "127.0.0.1": false, "169.254.1.1": false, "224.0.0.1": false, "255.255.255.255": false,
		} {
			if p.Contains(netip.MustParseAddr(ip)) != want {
				t.Errorf("%s coverage %s want %t", source, ip, want)
			}
		}
		again, err := systemtun.Normalize(p)
		if err != nil || !reflect.DeepEqual(again, p) {
			t.Fatalf("unstable plan %s: %v", source, err)
		}
	}
}

func TestTUNDomainRoutesRespectUserExclusions(t *testing.T) {
	c := &reconnectClient{resources: easyconnect.Resources{
		Routes: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")},
		Bypass: []netip.Prefix{netip.MustParsePrefix("10.0.0.64/28")},
	}}
	ip := netip.MustParseAddr
	const exclude = "10.0.0.8,10.0.0.9/32,10.0.0.16/28,10.0.0.42"
	// The gateway falls inside a bypassed subnet. One SSH address is
	// explicitly bypassed too, while the other is only an endpoint.
	p, err := tunPlan(t.Context(), c, "auto", "", "", exclude, "https://10.0.0.17", ip("10.0.0.42"), ip("10.0.0.43"))
	if err != nil {
		t.Fatal(err)
	}
	var added []netip.Addr
	runtime := tunRuntime{addRoute: func(_ string, addr netip.Addr) error {
		added = append(added, addr)
		return nil
	}}
	learn := runtime.domainRouteHandler(t.Context(), "fake", p, make(learnedRoutes))
	for _, addr := range []netip.Addr{ip("10.0.0.8"), ip("10.0.0.9"), ip("10.0.0.17"), ip("10.0.0.42"), ip("10.0.0.65")} {
		if p.Contains(addr) {
			t.Errorf("initial routes include bypassed address %s", addr)
		}
		if err := learn(addr); err != nil {
			t.Errorf("DNS answer for bypassed address %s would stop the tunnel: %v", addr, err)
		}
	}
	if endpoint := ip("10.0.0.43"); p.Contains(endpoint) || learn(endpoint) == nil {
		t.Fatalf("endpoint %s lost its underlay protection", endpoint)
	}
	for _, addr := range []netip.Addr{ip("10.0.0.10"), ip("10.0.1.1"), ip("10.0.1.1")} {
		if err := learn(addr); err != nil {
			t.Fatal(err)
		}
	}
	if !reflect.DeepEqual(added, []netip.Addr{ip("10.0.1.1")}) {
		t.Fatalf("unexpected DNS routes: %v", added)
	}
}

func TestCustomGlobalConfig(t *testing.T) {
	cfg, err := loadConfig(writeConfig(t, minimalConfig+"  tun_routes:\n    mode: manual\n    include: [0.0.0.0/0]\n    exclude: [192.168.0.0/16, 10.0.0.8]\n"))
	if err != nil || cfg.Routes != "0.0.0.0/0" || cfg.Exclude != "192.168.0.0/16,10.0.0.8" {
		t.Fatal(err, cfg.Routes, cfg.Exclude)
	}
}

func TestGatewayMappingUsesEffectiveRoutes(t *testing.T) {
	p := systemtun.Plan{Manual: true, Routes: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}}
	self := netip.MustParseAddr("10.0.0.1")
	in, out := netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("10.1.0.2")
	got := routedGatewayHosts(p, self, map[string][]netip.Addr{"a.test": {self, in, out}, "b.test": {out}})
	if !reflect.DeepEqual(got, map[string][]netip.Addr{"a.test": {in}}) {
		t.Fatal(got)
	}
}
