package client

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"uneasyconnect/internal/diagnostic"
	"uneasyconnect/internal/easyconnect"
	"uneasyconnect/internal/protocol"
	"uneasyconnect/internal/systemtun"
)

func TestRestrictedTUNPlan(t *testing.T) {
	self := netip.MustParseAddr("192.0.2.1")
	target := netip.MustParseAddr("198.51.100.42")
	host := netip.PrefixFrom(target, 32)
	c := &reconnectClient{resources: easyconnect.Resources{
		Routes: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), host},
	}}
	for _, source := range []string{"auto", "0.0.0.0/0", host.String()} {
		p, err := tunPlan(t.Context(), c, source, "", "", "", "https://203.0.113.1")
		if err != nil {
			t.Fatal(err)
		}
		p.Guarded = []netip.Addr{target}
		s := testSession(t, &Manager{}, "guard")
		var report strings.Builder
		ctx := diagnostic.Start(diagnostic.WithSink(t.Context(), func(line string) { report.WriteString(line) }), "easyconnect")
		ready, err := s.finalizeTUNPlan(ctx, self, p)
		if err != nil || !slices.Contains(ready.Routes, host) {
			t.Fatal("final TUN plan lost restricted host", err)
		}
		checkBlocked := func(self netip.Addr, detail string) {
			t.Helper()
			_, err := s.finalizeTUNPlan(ctx, self, p)
			if !errors.Is(err, systemtun.ErrGuardedRoute) || retrySession(err) || !strings.Contains(err.Error(), target.String()) || !strings.Contains(err.Error(), detail) {
				t.Fatalf("route conflict must identify the affected address without retry: %v", err)
			}
		}
		checkBlocked(target, "当前 VPN 分配的 IP 地址")
		p.Bypass = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
		checkBlocked(self, "已排除的网段 198.51.100.0/24")
		p.Bypass = nil
		// An actual socket may use a different IP than the original URL.
		if err := s.protect(target); err != nil {
			t.Fatal(err)
		}
		checkBlocked(self, "连接 VPN 服务器所需的地址")
		for _, field := range []string{"reason=restricted_route", "reason=self", "reason=excluded", "prefix=" + host.String()} {
			if !strings.Contains(report.String(), field) {
				t.Fatalf("missing diagnostic %s", field)
			}
		}
	}
}

func TestRestrictedTUNNotice(t *testing.T) {
	ip := netip.MustParseAddr("198.51.100.42")
	p := systemtun.Plan{Routes: []netip.Prefix{netip.PrefixFrom(ip, 32)}, Guarded: []netip.Addr{ip}}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var out strings.Builder
	noop := func() error { return nil }
	err := runTUNRuntime(ctx, &reconnectClient{}, &protocol.Tunnel{}, p, nil, &out, cancel, tunRuntime{
		open: func(netip.Addr, systemtun.PacketTunnel, systemtun.Plan) (tunRuntimeSession, error) {
			return tunRuntimeSession{name: "mock", close: noop}, nil
		},
		hosts: func(context.Context, vpnClient, *protocol.Tunnel, string, systemtun.Plan, map[string][]netip.Addr) (func() error, <-chan error, error) {
			return noop, nil, nil
		},
	})
	if err != nil || !strings.Contains(out.String(), "部分资源受限") || strings.Contains(out.String(), ip.String()) {
		t.Fatal("missing or unsafe session message")
	}
}
