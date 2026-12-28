package atrust

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"testing"

	refclient "uneasyconnect/internal/atrustref/client"
	"uneasyconnect/internal/atrustref/resolve"
	"uneasyconnect/internal/easyconnect"
	"uneasyconnect/internal/protocol"
	"uneasyconnect/internal/vpn"
)

type fakeStream struct {
	domains refclient.DomainResources
	l3      net.IP
	dial    func(context.Context, *net.TCPAddr) (net.Conn, error)
}

func (f fakeStream) Excluded(_ string, host string, _ netip.Addr, _ string, _ int) bool {
	return host == "blocked.example"
}
func (f fakeStream) DomainResources() (refclient.DomainResources, error) { return f.domains, nil }
func (f fakeStream) HasL3TCP(ip net.IP, port int) bool                   { return port == 80 && f.l3.Equal(ip) }
func (f fakeStream) DialTCP(ctx context.Context, addr *net.TCPAddr) (net.Conn, error) {
	return f.dial(ctx, addr)
}

func TestStreamDomainSelection(t *testing.T) {
	ip := netip.MustParseAddr("10.1.1.1")
	core := fakeStream{domains: refclient.DomainResources{
		"git.example": {{AppID: "exact", Protocol: "tcp", PortMin: 80, PortMax: 80, AddrPretend: true}},
		".example":    {{AppID: "wild", Protocol: "all", PortMin: 1, PortMax: 65535}},
		"l3.example":  {{AppID: "l3", Protocol: "tcp", PortMin: 80, PortMax: 443, EnableTCPPrefL3: true, AddrPretend: true}},
	}, l3: net.IP(ip.AsSlice())}
	for _, tc := range []struct {
		host             string
		port             int
		app, domain, dst string
		want             error
	}{
		{"Git.Example.", 80, "exact", "git.example", "0.0.0.0", nil},
		{"git.example", 443, "wild", "git.example", ip.String(), nil},
		{"a.b.example", 80, "wild", "a.b.example", ip.String(), nil},
		{"otherexample", 80, "", "otherexample", ip.String(), nil},
		{"l3.example", 80, "", "", "", easyconnect.ErrStreamUnhandled},
		{"l3.example", 443, "", "", "", easyconnect.ErrStreamUnhandled},
		{"blocked.example", 80, "", "", "", refclient.ErrResourceNotFound},
	} {
		t.Run(net.JoinHostPort(tc.host, fmt.Sprint(tc.port)), func(t *testing.T) {
			called := false
			core.dial = func(ctx context.Context, addr *net.TCPAddr) (net.Conn, error) {
				called = true
				rule, _ := ctx.Value(resolve.ContextKeyDomainResource).(refclient.DomainResource)
				name, _ := ctx.Value(resolve.ContextKeyResolveHost).(string)
				if name != tc.domain || rule.AppID != tc.app || resolve.IgnoreTCPPrefL3(ctx) || addr.IP.String() != tc.dst || addr.Port != tc.port {
					t.Fatalf("unexpected dial %s %s %v", name, rule.AppID, addr)
				}
				left, right := net.Pipe()
				right.Close()
				return left, nil
			}
			conn, err := newStreamDial(core)(t.Context(), tc.host, tc.port, false, func() (netip.Addr, error) {
				if tc.app == "exact" || tc.dst == "" {
					t.Fatal("unexpected lookup before packet routing")
				}
				return ip, nil
			})
			if conn != nil {
				conn.Close()
			}
			if !errors.Is(err, tc.want) || called != (tc.dst != "") {
				t.Fatalf("dial=%v error=%v", called, err)
			}
		})
	}
}

func TestStreamStaticMappingPerGrant(t *testing.T) {
	const host = "api.example"
	ip := netip.MustParseAddr
	core := fakeStream{domains: refclient.DomainResources{host: {
		{AppID: "a", Protocol: "tcp", PortMin: 443, PortMax: 443, AddrPretend: true,
			Mapping: &refclient.DomainMapping{IPs: []netip.Addr{ip("10.0.0.1"), ip("10.0.0.2")}}},
		{AppID: "b", Protocol: "tcp", PortMin: 8443, PortMax: 8443, AddrPretend: true,
			Mapping: &refclient.DomainMapping{IPs: []netip.Addr{ip("10.0.0.3"), ip("10.0.0.4")}}},
	}}}
	var rule refclient.DomainResource
	var dst *net.TCPAddr
	core.dial = func(ctx context.Context, addr *net.TCPAddr) (net.Conn, error) {
		rule, _ = ctx.Value(resolve.ContextKeyDomainResource).(refclient.DomainResource)
		dst = addr
		left, right := net.Pipe()
		right.Close()
		return left, nil
	}
	dial := newStreamDial(core)
	for _, tc := range []struct {
		port      int
		app, want string
		manual    bool
	}{
		{443, "a", "10.0.0.1", false},
		{8443, "b", "10.0.0.3", false},
		{443, "a", "10.0.0.9", true}, // A manual override must not advance the gateway rotation.
		{443, "a", "10.0.0.2", false},
		{443, "a", "10.0.0.1", false},
		{8443, "b", "10.0.0.4", false},
		{8443, "b", "10.0.0.3", false},
	} {
		conn, err := dial(t.Context(), host, tc.port, tc.manual, func() (netip.Addr, error) {
			if !tc.manual {
				t.Fatal("static grant fell back to shared host lookup")
			}
			return ip("10.0.0.9"), nil
		})
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
		if rule.AppID != tc.app || rule.AddrPretend || dst.IP.String() != tc.want || dst.Port != tc.port {
			t.Fatalf("want app %s at %s:%d, got %s at %v, addrPretend=%t", tc.app, tc.want, tc.port, rule.AppID, dst, rule.AddrPretend)
		}
	}
}

func TestStreamPrefersShortTunnelAndRespectsExclusions(t *testing.T) {
	short := refclient.DomainResource{AppID: "short", Protocol: "tcp", PortMin: 80, PortMax: 80, AddrPretend: true}
	long := refclient.DomainResource{AppID: "long", Protocol: "tcp", PortMin: 80, PortMax: 80, EnableTCPPrefL3: true}
	ip := netip.MustParseAddr("10.1.1.1")
	for _, order := range [][]refclient.DomainResource{{long, short}, {short, long}} {
		core := fakeStream{domains: refclient.DomainResources{"example": order}, l3: ip.AsSlice()}
		core.dial = func(ctx context.Context, addr *net.TCPAddr) (net.Conn, error) {
			rule, _ := ctx.Value(resolve.ContextKeyDomainResource).(refclient.DomainResource)
			if rule.AppID != short.AppID || !rule.AddrPretend || !addr.IP.IsUnspecified() {
				t.Fatalf("unexpected selection %v %v", rule, addr)
			}
			return nil, refclient.ErrResourceExcluded
		}
		dial := newStreamDial(core)
		for _, port := range []int{80, 443} {
			_, err := dial(t.Context(), "example", port, false, func() (netip.Addr, error) {
				t.Fatal("unexpected DNS query")
				return netip.Addr{}, nil
			})
			if !errors.Is(err, refclient.ErrResourceNotFound) {
				t.Fatal("retried a refused domain on L3", err)
			}
		}
	}
	core := fakeStream{l3: ip.AsSlice(), dial: func(context.Context, *net.TCPAddr) (net.Conn, error) {
		return nil, refclient.ErrResourceExcluded
	}}
	_, err := newStreamDial(core)(t.Context(), ip.String(), 80, false, func() (netip.Addr, error) { return ip, nil })
	if !errors.Is(err, refclient.ErrResourceExcluded) {
		t.Fatal("retried an excluded short-tunnel IP on L3", err)
	}
}

func TestStreamUsesMappedIPAndRejectsOnlyOneConnection(t *testing.T) {
	local, remote := net.Pipe()
	defer remote.Close()
	ip := netip.MustParseAddr("10.2.2.2")
	core := fakeStream{domains: refclient.DomainResources{
		"git.example": {{AppID: "mapped", Protocol: "tcp", PortMin: 80, PortMax: 80, AddrPretend: true}},
	}, dial: func(ctx context.Context, addr *net.TCPAddr) (net.Conn, error) {
		if rule, ok := ctx.Value(resolve.ContextKeyDomainResource).(refclient.DomainResource); ok && rule.AddrPretend {
			t.Fatal("explicit mapping ignored")
		}
		if !addr.IP.Equal(net.IP(ip.AsSlice())) {
			t.Fatalf("unexpected IP %v", addr)
		}
		if addr.Port != 80 {
			return nil, refclient.ErrResourceNotFound
		}
		left, right := net.Pipe()
		right.Close()
		return left, nil
	}}
	tunnel := &protocol.Tunnel{IP: netip.MustParseAddr("172.20.0.5"), PacketConn: local, StreamDial: newStreamDial(core)}
	n, err := vpn.New(tunnel, nil, map[string][]netip.Addr{"git.example": {netip.MustParseAddr("10.1.1.1")}}, map[string][]netip.Addr{"git.example": {ip}})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	if _, err := n.DialContext(t.Context(), "tcp", "git.example:443"); !errors.Is(err, refclient.ErrResourceNotFound) {
		t.Fatal(err)
	}
	for _, addr := range []string{"git.example:80", "10.2.2.2:80"} {
		conn, err := n.DialContext(t.Context(), "tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
	}
}

func TestStreamNoFallbackOnDNSOrTransportError(t *testing.T) {
	failure := errors.New("failed")
	core := fakeStream{l3: net.ParseIP("10.1.1.1"), dial: func(context.Context, *net.TCPAddr) (net.Conn, error) { return nil, failure }}
	dial := newStreamDial(core)
	for _, lookupErr := range []error{nil, context.DeadlineExceeded} {
		_, err := dial(t.Context(), "git.example", 80, false, func() (netip.Addr, error) { return netip.MustParseAddr("10.1.1.1"), lookupErr })
		if lookupErr != nil && err != lookupErr || lookupErr == nil && err != failure {
			t.Fatal(err)
		}
	}
}

func TestStreamIPRequiresL3GrantAfterTCPMiss(t *testing.T) {
	ip := netip.MustParseAddr("10.1.1.1")
	core := fakeStream{l3: net.IP(ip.AsSlice()), dial: func(context.Context, *net.TCPAddr) (net.Conn, error) {
		return nil, fmt.Errorf("tcp: %w", refclient.ErrResourceNotFound)
	}}
	dial := newStreamDial(core)
	for _, host := range []string{"git.example", ip.String()} {
		for port, want := range map[int]error{80: easyconnect.ErrStreamUnhandled, 443: refclient.ErrResourceNotFound} {
			_, err := dial(t.Context(), host, port, false, func() (netip.Addr, error) { return ip, nil })
			if !errors.Is(err, want) {
				t.Fatalf("%s:%d got %v, want %v", host, port, err, want)
			}
		}
	}
}
