package atrust

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"uneasyconnect/internal/atrustref/client"
	"uneasyconnect/internal/protocol"
	"uneasyconnect/internal/vpn"
)

const mappedServices = `{"data":{"appList":{"data":{"appInfo":[{"apps":[
	{"id":"web","nodeGroupId":"g","accessModel":"L3VPN","addressList":[
		{"host":"Api.Test.","port":"443","protocol":"tcp","ip":["10.0.0.1"]},
		{"host":"api.test","port":"443","protocol":"tcp","ip":["10.0.0.1","10.0.0.3"]},
		{"host":"api.test","port":"8443","protocol":"tcp","ip":["10.0.0.2"]}]},
	{"id":"udp","nodeGroupId":"g","accessModel":"L3VPN","addressList":[
		{"host":"api.test","port":"443","protocol":"udp","ip":["10.0.0.4"]},
		{"host":"api.test","port":"8443","protocol":"udp","ip":["10.0.0.5"]}]}
]}]}}}}`

func mappedFixture(t *testing.T) (*Client, *routeServer, *protocol.Tunnel) {
	t.Helper()
	c, a, b := routeFixture(t)
	if err := c.parseResource([]byte(mappedServices)); err != nil {
		t.Fatal(err)
	}
	fixedRoute(c, a, b)
	c.tcpTunnelZeroRTT = true
	ip := netip.MustParseAddr("192.0.2.8")
	c.setIP(ip.AsSlice())
	var err error
	c.l3Tunnel, err = NewL3Tunnel(c)
	if err != nil {
		t.Fatal(err)
	}
	packet, err := c.NewL3Conn()
	if err != nil {
		t.Fatal(err)
	}
	return c, a, &protocol.Tunnel{IP: ip, PacketConn: packet}
}

func TestTUNServiceMapping(t *testing.T) {
	c, node, tunnel := mappedFixture(t)
	options := TUNOptions{Pool: netip.MustParsePrefix("198.18.0.0/24")}
	bridge, err := c.NewTUNConn(t.Context(), tunnel.PacketConn, options)
	if err != nil {
		t.Fatal(err)
	}
	defer bridge.Close()
	n := tunNetwork(t, bridge)
	var first netip.Addr
	for i, want := range []string{"10.0.0.1", "10.0.0.3", "10.0.0.1"} {
		alias, err := bridge.Lookup(t.Context(), "api.test")
		if err != nil {
			t.Fatal(err)
		}
		if _, addr, ok := bridge.shortTarget(alias, 443); !ok || addr.IP.String() != want {
			t.Fatal("wrong backend after rotation", alias, addr)
		}
		if i == 1 && alias == first || i == 2 && alias != first {
			t.Fatal("rotation replaced an alias", alias, first)
		}
		if i == 0 {
			first = alias
		}
	}
	// One cached DNS response must work for both ports and protocols.
	for _, tc := range []struct{ port, tcp, udp string }{{"443", "10.0.0.1", "10.0.0.4"}, {"8443", "10.0.0.2", "10.0.0.5"}} {
		addr := net.JoinHostPort(first.String(), tc.port)
		tunEcho(t, n, "tcp", addr).Close()
		if req := mappingRequest(t, node.shortRequests); req.AppID != "web" || req.DestIP != tc.tcp || req.DestAddr != "api.test:"+tc.port {
			t.Fatalf("tcp %s expected %s, got %s (%s)", tc.port, tc.tcp, req.DestIP, req.AppID)
		}
		tunEcho(t, n, "udp", addr).Close()
		if req := mappingRequest(t, node.longRequests); req.AppID != "udp" || req.IP.DestAddr != tc.udp {
			t.Fatalf("udp %s expected %s, got %s (%s)", tc.port, tc.udp, req.IP.DestAddr, req.AppID)
		}
	}
}

func TestProxyServiceMapping(t *testing.T) {
	_, node, tunnel := mappedFixture(t)
	n, err := vpn.New(tunnel, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	for _, tc := range []struct{ port, ip string }{{"443", "10.0.0.4"}, {"443", "10.0.0.4"}, {"8443", "10.0.0.5"}} {
		tunEcho(t, n, "udp", "api.test:"+tc.port)
		if req := mappingRequest(t, node.longRequests); req.AppID != "udp" || req.IP.DestAddr != tc.ip {
			t.Fatalf("udp %s expected %s, got %s (%s)", tc.port, tc.ip, req.IP.DestAddr, req.AppID)
		}
	}
}

func TestProxyServiceMappingOverride(t *testing.T) {
	_, node, tunnel := mappedFixture(t)
	override := netip.MustParseAddr("10.0.0.9")
	n, err := vpn.New(tunnel, nil, map[string][]netip.Addr{"api.test": {override}})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	tunEcho(t, n, "udp", "Api.Test.:443")
	if req := mappingRequest(t, node.longRequests); req.IP.DestAddr != override.String() || req.AppID != "udp" {
		t.Fatal("manual address lost on L3", req.IP.DestAddr, req.AppID)
	}
}

func mappingRequest[T any](t *testing.T, requests <-chan T) T {
	t.Helper()
	select {
	case req := <-requests:
		return req
	case <-time.After(2 * time.Second):
		t.Fatal("missing gateway authorization")
		var zero T
		return zero
	}
}

func TestTUNServiceMappingRoutesAndOverrides(t *testing.T) {
	c, _, tunnel := mappedFixture(t)
	defer tunnel.Close()
	only := netip.MustParseAddr("10.0.0.3")
	override := netip.MustParseAddr("10.0.0.9")
	opts := TUNOptions{
		Pool:   netip.MustParsePrefix("198.18.0.0/24"),
		Routed: func(ip netip.Addr) bool { return ip == only || ip == override },
	}
	for _, manual := range []bool{false, true} {
		if manual {
			opts.Hosts = map[string][]netip.Addr{"api.test": {override}}
		}
		b := &TUNConn{ctx: t.Context(), domains: newTUNDomains(opts, c.domainResources)}
		alias, err := b.Lookup(t.Context(), "api.test")
		if err != nil {
			t.Fatal(err)
		}
		target, _ := b.domains.target(alias)
		for _, tc := range []struct {
			protocol string
			port     int
		}{{"tcp", 443}, {"tcp", 8443}, {"udp", 443}} {
			dest, grant := b.domains.service(target, tc.protocol, tc.port)
			switch {
			case manual:
				if grant.AppID == "" || dest.real != override || grant.AddrPretend {
					t.Fatal("manual override ignored", dest, grant)
				}
			case tc.protocol == "tcp" && tc.port == 443:
				if grant.AppID != "web" || dest.real != only {
					t.Fatal("wrong filtered address", dest, grant)
				}
			case grant.AppID != "":
				t.Fatal("blocked service borrowed a different port's address", dest, grant)
			}
		}
	}
	if got := c.domainResources["api.test"][0].Mapping.IPs; len(got) != 2 {
		t.Fatal("route filtering modified the original resource", got)
	}
}

func TestTUNServiceMappingWithVPNDNS(t *testing.T) {
	static := netip.MustParseAddr("10.0.0.1")
	dynamic := netip.MustParseAddr("10.0.0.2")
	rules := client.DomainResources{"api.test": {
		{AppID: "web", Protocol: "tcp", PortMin: 443, PortMax: 443, Mapping: &client.DomainMapping{IPs: []netip.Addr{static}}},
		{AppID: "udp", Protocol: "udp", PortMin: 443, PortMax: 443},
	}}
	for _, answer := range []netip.Addr{dynamic, {}} {
		opts := TUNOptions{Pool: netip.MustParsePrefix("198.18.0.0/24")}
		if answer.IsValid() {
			opts.Resolve = func(context.Context, string) (netip.Addr, error) { return answer, nil }
		}
		b := &TUNConn{ctx: t.Context(), domains: newTUNDomains(opts, rules)}
		alias, err := b.Lookup(t.Context(), "api.test")
		if err != nil {
			t.Fatal(err)
		}
		target, _ := b.domains.target(alias)
		tcp, _ := b.domains.service(target, "tcp", 443)
		udp, _ := b.domains.service(target, "udp", 443)
		if tcp.real != static || udp.real != answer {
			t.Fatal("static and DNS answers mixed", tcp, udp)
		}
	}
}
