package atrust

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"uneasyconnect/internal/atrustref/client"
	"uneasyconnect/internal/atrustref/resolve"
	"uneasyconnect/internal/protocol"
	"uneasyconnect/internal/vpn"
)

func TestProxyAndTUNDomainL3(t *testing.T) {
	core, a, b := routeFixture(t)
	if err := core.parseResource([]byte(`{"data":{"appList":{"data":{"appInfo":[{"apps":[
		{"id":"exact","nodeGroupId":"g","accessModel":"L3VPN","enableTCPPrefL3":true,
		 "addressList":[{"host":"api.test","port":"443","protocol":"all"}]},
		{"id":"wild","nodeGroupId":"g","accessModel":"L3VPN","enableTCPPrefL3":true,
		 "addressList":[{"host":"*.test","port":"443","protocol":"all"}],
		 "excludeAddressList":[{"host":"blocked.test"},{"host":"10.0.0.8/30"}]}
	]}]}}}}`)); err != nil {
		t.Fatal(err)
	}
	local := netip.MustParseAddr("192.0.2.8")
	matchPacket := core.PacketMatcher()
	for _, tc := range []struct {
		host string
		port uint16
		want bool
	}{{"api.test", 443, true}, {"web.test", 443, true}, {"blocked.test", 443, false}, {"api.test", 80, false}} {
		if known, allowed, _ := matchPacket("udp", tc.host, tc.port); !known || allowed != tc.want {
			t.Fatal(tc, known, allowed)
		}
	}
	dest := netip.MustParseAddr("10.0.0.1")
	mappings := map[string][]netip.Addr{
		"api.test": {dest}, "web.test": {dest}, "blocked.test": {dest}, "bad.test": {netip.MustParseAddr("10.0.0.9")},
	}
	fixedRoute(core, a, b)
	core.setIP(local.AsSlice())
	tunnel, err := NewL3Tunnel(core)
	if err != nil {
		t.Fatal(err)
	}
	core.l3Tunnel = tunnel
	packet, err := core.NewL3Conn()
	if err != nil {
		t.Fatal(err)
	}
	proxy, err := vpn.New(&protocol.Tunnel{IP: local, PacketConn: packet}, nil, mappings)
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	// The test gateway accepts L3 authorizations and echoes UDP. It does
	// not answer TCP SYNs, so stop the dial once its actual request arrives.
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := proxy.DialContext(ctx, "tcp", "Api.Test.:443")
		result <- err
	}()
	select {
	case req := <-a.longRequests:
		if req.Domain != "api.test" || req.IP.DestAddr != dest.String() || req.IP.Protocol != 6 || req.AppID != "exact" {
			t.Fatal(req.Domain, req.AppID, req.IP)
		}
	case err := <-result:
		t.Fatal("missing L3 TCP authorization", err)
	}
	cancel()
	<-result
	for _, addr := range []string{"10.0.0.1:443", "blocked.test:443", "bad.test:443", "api.test:80", "test:443"} {
		for _, proto := range []string{"tcp", "udp"} {
			if _, err := proxy.DialContext(t.Context(), proto, addr); err == nil {
				t.Fatalf("allowed %s %s", proto, addr)
			}
		}
	}
	for _, target := range []struct{ name, app string }{{"api.test", "exact"}, {"web.test", "wild"}} {
		conn := tunEcho(t, proxy, "udp", target.name+":443")
		if req := <-a.longRequests; req.Domain != target.name || req.AppID != target.app || req.IP.DestAddr != dest.String() {
			t.Fatal(req.Domain, req.AppID, req.IP)
		}
		if _, err := proxy.DialContext(t.Context(), "udp", conn.RemoteAddr().String()); !errors.Is(err, client.ErrResourceNotFound) {
			t.Fatal("raw alias was usable as an IP", err)
		}
	}
	proxy.Close()
	second, err := core.NewL3Conn()
	if err != nil {
		t.Fatal(err)
	}
	bridge, err := core.NewTUNConn(t.Context(), second, TUNOptions{Pool: netip.MustParsePrefix("198.18.0.0/24"), Hosts: mappings})
	if err != nil {
		t.Fatal(err)
	}
	defer bridge.Close()
	n := tunNetwork(t, bridge)
	for _, target := range []struct{ name, app string }{{"api.test", "exact"}, {"web.test", "wild"}} {
		alias, err := bridge.Lookup(t.Context(), target.name)
		if err != nil {
			t.Fatal(err)
		}
		tunEcho(t, n, "udp", alias.String()+":443")
		if req := <-a.longRequests; req.Domain != target.name || req.AppID != target.app || req.IP.DestAddr != dest.String() {
			t.Fatal(req.Domain, req.AppID, req.IP)
		}
	}
}

func TestProxyExcludedApplications(t *testing.T) {
	bridge, a, _ := tunFixture(t)
	core := bridge.client
	core.exclusions = map[string][]resourceAddress{
		"short":   {{Protocol: "tcp", Port: "440-445", Host: "10.20.0.0/24"}},
		"long":    {{Protocol: "all", Port: "8443", Host: "10.20.0.1-10.20.0.9"}},
		"gateway": {{Protocol: "tcp", Host: "*.corp.test"}},
		"mapped":  {{Protocol: "tcp", IP: []string{"10.20.0.1"}}},
	}
	ip := net.ParseIP("10.20.0.1")
	for _, host := range []string{"", "child.corp.test", "www.corp.test"} {
		ctx := t.Context()
		addr := &net.TCPAddr{IP: ip, Port: 443}
		if host != "" {
			rule, _ := core.domainResources.Select(host, "tcp", addr.Port)
			if host == "www.corp.test" {
				rule.AddrPretend = false
			} else {
				addr.IP = net.IPv4zero
			}
			ctx = context.WithValue(ctx, resolve.ContextKeyResolveHost, host)
			ctx = context.WithValue(ctx, resolve.ContextKeyDomainResource, rule)
		}
		if _, err := core.DialTCP(ctx, addr); !errors.Is(err, client.ErrResourceExcluded) {
			t.Fatal("short tunnel missed exclusion", host, err)
		}
	}
	if core.HasL3TCP(ip, 8443) || !core.HasL3TCP(ip, 443) || a.auth.Load() != 0 {
		t.Fatal("excluded request reached node or wrong port denied")
	}
}

func TestStandaloneICMPPolicy(t *testing.T) {
	c := &Client{}
	if err := c.parseResource([]byte(`{"data":{"appList":{"data":{"appInfo":[{"apps":[
		{"id":"ping","nodeGroupId":"g","accessModel":"L3VPN","addressList":[
		 {"host":"10.0.0.1","protocol":"icmp"},{"host":"probe.test","protocol":"icmp","port":"*"}]}
	]}]}}}}`)); err != nil {
		t.Fatal(err)
	}
	for _, protocol := range []string{"icmp", "tcp", "udp"} {
		_, ipMatch := c.resourceIndex.Match(net.ParseIP("10.0.0.1"), protocol, 0)
		rule, _ := c.domainResources.Select("probe.test", protocol, 0)
		if want := protocol == "icmp"; ipMatch != want || (rule.AppID != "") != want {
			t.Fatal("unexpected ICMP grant", protocol)
		}
	}
}

func TestUnifiedTCPMatcher(t *testing.T) {
	c := &Client{}
	if err := c.parseResource([]byte(tunRules)); err != nil {
		t.Fatal(err)
	}
	c.exclusions = map[string][]resourceAddress{"short": {{Host: "10.20.0.1", Port: "443"}}, "gateway": {{Host: "blocked.corp.test"}}}
	match := c.TCPMatcher()
	for _, tc := range []struct {
		host string
		port uint16
		want bool
	}{
		{"10.20.0.1", 443, false}, {"10.20.0.1", 8443, true}, {"10.20.0.2", 60, true}, {"10.20.0.2", 61, false},
		{"service.corp.test", 443, true}, {"blocked.corp.test", 443, false}, {"service.corp.test", 80, false}, {"other.test", 443, false},
	} {
		if match(tc.host, tc.port) != tc.want {
			t.Error(tc)
		}
	}
}
