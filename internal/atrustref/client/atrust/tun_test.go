package atrust

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"uneasyconnect/internal/atrustref/internal/zctcpip"
	"uneasyconnect/internal/mappingdns"
	"uneasyconnect/internal/protocol"
	"uneasyconnect/internal/vpn"
)

// Reflect UDP datagrams and ICMP echo requests through the L3 data frames.
func (s *routeServer) serveL3(conn net.Conn) {
	var h [2]byte
	for {
		if _, err := io.ReadFull(conn, h[:]); err != nil || h[0] != l3Version {
			return
		}
		kind := h[1]
		if kind == cmdDataReq {
			if _, err := io.ReadFull(conn, h[:1]); err != nil {
				return
			}
			if _, err := io.CopyN(io.Discard, conn, int64(h[0])+3); err != nil {
				return
			}
		}
		if _, err := io.ReadFull(conn, h[:]); err != nil {
			return
		}
		p := make(zctcpip.IPv4Packet, binary.BigEndian.Uint16(h[:]))
		if _, err := io.ReadFull(conn, p); err != nil {
			return
		}
		switch kind {
		case cmdAuthReq:
			var req authRequestIP
			if json.Unmarshal(p, &req) != nil {
				return
			}
			s.longRequests <- req
			data, _ := json.Marshal(authResponseIP{Data: authResponseIPData{ConntrackHash: req.ConntrackHash, ConnectToken: "ok"}})
			reply := binary.BigEndian.AppendUint16([]byte{l3Version, cmdAuthResp, 0}, uint16(len(data)))
			if _, err := conn.Write(append(reply, data...)); err != nil {
				return
			}
		case cmdDataReq:
			if !validTransportPacket(p) || p.Protocol() == zctcpip.TCP {
				continue
			}
			for i := 12; i < 16; i++ {
				p[i], p[i+4] = p[i+4], p[i]
			}
			u := p.Payload()
			if p.Protocol() == zctcpip.ICMP {
				icmp := zctcpip.ICMPPacket(u)
				if icmp.Type() != zctcpip.ICMPTypePingRequest || zctcpip.Checksum(0, u) != [2]byte{} {
					continue
				}
				icmp.SetType(zctcpip.ICMPTypePingResponse)
				icmp.ResetChecksum()
			} else {
				u[0], u[1], u[2], u[3] = u[2], u[3], u[0], u[1]
			}
			reply := binary.BigEndian.AppendUint16([]byte{l3Version, cmdDataResp}, uint16(len(p)))
			if _, err := conn.Write(append(reply, p...)); err != nil {
				return
			}
		default:
			return
		}
	}
}

const tunRules = `{"data":{"appList":{"data":{"appInfo":[{"apps":[
 {"id":"short","nodeGroupId":"g","accessModel":"L3VPN","addressList":[{"host":"10.20.0.1","port":"443","protocol":"tcp"}]},
 {"id":"long","nodeGroupId":"g","accessModel":"L3VPN","enableTCPPrefL3":true,"addressList":[{"host":"10.20.0.1","port":"8443","protocol":"tcp"},{"host":"10.20.0.1","port":"443","protocol":"tcp"}]},
 {"id":"shared","nodeGroupId":"g","accessModel":"L3VPN","addressList":[{"host":"10.20.0.2","port":"50-60","protocol":"all"}]},
 {"id":"gateway","nodeGroupId":"g","accessModel":"L3VPN","addressList":[{"host":"*.corp.test","port":"443","protocol":"tcp"}]},
 {"id":"local","nodeGroupId":"g","accessModel":"L3VPN","addrPretend":false,"addressList":[{"host":"api.corp.test","port":"443","protocol":"all"}]},
 {"id":"mapped","nodeGroupId":"g","accessModel":"L3VPN","addressList":[{"host":"www.corp.test","port":"443","protocol":"all"}]}
]}]}}}}`

func tunFixture(t *testing.T) (*TUNConn, *routeServer, *routeServer) {
	t.Helper()
	c, a, b := routeFixture(t)
	if err := c.parseResource([]byte(tunRules)); err != nil {
		t.Fatal(err)
	}
	fixedRoute(c, a, b)
	c.setIP(net.ParseIP("192.0.2.8"))
	var err error
	c.l3Tunnel, err = NewL3Tunnel(c)
	if err != nil {
		t.Fatal(err)
	}
	packet, err := c.NewL3Conn()
	if err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("10.20.0.1")
	bridge, err := c.NewTUNConn(context.Background(), packet, TUNOptions{
		Pool:  netip.MustParsePrefix("198.18.0.0/24"),
		Names: []string{".corp.test", "www.corp.test", "api.corp.test"},
		Hosts: map[string][]netip.Addr{"www.corp.test": {ip}},
		Resolve: func(ctx context.Context, name string) (netip.Addr, error) {
			if name != "api.corp.test" {
				t.Errorf("unexpected lookup %s", name)
			}
			return ip, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { bridge.Close() })
	return bridge, a, b
}

func tunNetwork(t *testing.T, bridge *TUNConn) *vpn.Network {
	t.Helper()
	n, err := vpn.New(&protocol.Tunnel{IP: netip.MustParseAddr("192.0.2.8"), PacketConn: bridge}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { n.Close() })
	return n
}

func tunEcho(t *testing.T, n *vpn.Network, network, addr string) net.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	conn, err := n.DialContext(ctx, network, addr)
	if err != nil {
		t.Fatal(addr, err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	payload := []byte("udp echo!")
	if network == "tcp" {
		payload = bytes.Repeat([]byte(addr), 1900)
	}
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, reply); err != nil || !bytes.Equal(payload, reply) {
		t.Fatal(addr, err)
	}
	return conn
}

func TestTUNShortAndL3(t *testing.T) {
	bridge, a, b := tunFixture(t)
	n := tunNetwork(t, bridge)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	a.deny.Store(true)
	if conn, err := n.DialContext(ctx, "tcp", "10.20.0.1:443"); err == nil {
		conn.Close()
		t.Fatal("denied connection succeeded")
	}
	if ctx.Err() != nil || a.tcp.Load() != 1 || b.auth.Load() != 0 {
		t.Fatal("denial timed out or retried")
	}
	<-a.shortRequests
	a.deny.Store(false)
	tunEcho(t, n, "tcp", "10.20.0.1:443")
	if req := <-a.shortRequests; req.AppID != "short" {
		t.Fatal(req.AppID)
	}
	stream := tunEcho(t, n, "tcp", "10.20.0.2:53")
	if req := <-a.shortRequests; req.AppID != "shared" {
		t.Fatal(req.AppID)
	}
	datagrams := tunEcho(t, n, "udp", "10.20.0.2:53")
	if req := <-a.longRequests; req.AppID != "shared" {
		t.Fatal(req.AppID)
	}
	// Keep both paths in flight, then consume their replies in reverse order.
	deadline := time.Now().Add(3 * time.Second)
	stream.SetDeadline(deadline)
	datagrams.SetDeadline(deadline)
	data := bytes.Repeat([]byte("short"), 4000)
	if _, err := stream.Write(data); err != nil {
		t.Fatal(err)
	}
	for i := range 12 {
		if _, err := datagrams.Write([]byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 12 {
		var got [1]byte
		if _, err := io.ReadFull(datagrams, got[:]); err != nil || int(got[0]) != i {
			t.Fatal(got, err)
		}
	}
	got := make([]byte, len(data))
	if _, err := io.ReadFull(stream, got); err != nil || !bytes.Equal(got, data) {
		t.Fatal("mixed TCP reply", err)
	}
	select {
	case err := <-n.Errors():
		t.Fatal(err)
	default:
	}
}

func TestTUNDomainAuthorization(t *testing.T) {
	bridge, a, _ := tunFixture(t)
	bridge.client.tcpTunnelZeroRTT = true
	n := tunNetwork(t, bridge)
	dns, err := mappingdns.Start(t.Context(), bridge.domains.Hosts, nil, nil, bridge)
	if err != nil {
		t.Fatal(err)
	}
	defer dns.Close()
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, dns.Address().String())
	}}
	if _, err := bridge.Lookup(t.Context(), "corp.test"); err == nil {
		t.Fatal("wildcard matched apex")
	}
	seen := map[netip.Addr]bool{}
	for _, tc := range []struct{ name, app, real string }{
		{"abc.corp.test", "gateway", ""},
		{"www.corp.test", "mapped", "10.20.0.1"},
		{"api.corp.test", "local", "10.20.0.1"},
	} {
		ips, err := resolver.LookupNetIP(t.Context(), "ip4", tc.name+".")
		if err != nil || len(ips) != 1 {
			t.Fatal(tc.name, ips, err)
		}
		ip := ips[0].Unmap()
		if seen[ip] || !bridge.domains.Pool.Contains(ip) {
			t.Fatal(ip)
		}
		seen[ip] = true
		if again, _ := bridge.Lookup(t.Context(), tc.name); again != ip {
			t.Fatal(again)
		}
		tunEcho(t, n, "tcp", ip.String()+":443")
		if req := <-a.shortRequests; req.AppID != tc.app || req.DestAddr != tc.name+":443" || req.DestIP != tc.real {
			t.Fatal(req.AppID, req.DestAddr, req.DestIP)
		}
		if tc.app == "local" {
			tunEcho(t, n, "udp", ip.String()+":443")
			if req := <-a.longRequests; req.Domain != tc.name || req.IP.DestAddr != tc.real || req.AppID != "local" {
				t.Fatal(req.AppID, req.Domain, req.IP)
			}
		}
	}
}

func TestTUNLineSwitchAndShutdown(t *testing.T) {
	bridge, a, b := tunFixture(t)
	n := tunNetwork(t, bridge)
	conn := tunEcho(t, n, "tcp", "10.20.0.1:443")
	bridge.client.switchLine(bridge.client.routes["g"], nodeLine{b.addr, b.addr})
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("old stream survived switch")
	} else if e, ok := err.(net.Error); ok && e.Timeout() {
		t.Fatal(err)
	}
	tunEcho(t, n, "tcp", "10.20.0.1:443")
	if a.tcp.Load() != 1 || b.tcp.Load() != 1 {
		t.Fatal(a.tcp.Load(), b.tcp.Load())
	}
	done := make(chan struct{})
	go func() { n.Close(); bridge.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("shutdown stalled")
	}
	if _, err := bridge.Write(nil); err != net.ErrClosed {
		t.Fatal(err)
	}
}

func TestTUNSameSocketSharedIP(t *testing.T) {
	bridge, a, _ := tunFixture(t)
	var previous uint16
	for i, name := range []string{"www.corp.test", "api.corp.test", "www.corp.test", "api.corp.test"} {
		addr, err := bridge.Lookup(t.Context(), name)
		if err != nil {
			t.Fatal(err)
		}
		p := tunSYN(443)[:29]
		p.SetTotalLength(29)
		p.SetProtocol(zctcpip.UDP)
		binary.BigEndian.PutUint16(p[24:], 9)
		p[26], p[28] = 1, byte(i)
		rewriteIP(p, addr, false)
		if _, err = bridge.Write(p); err != nil {
			t.Fatal(err)
		}
		if i < 2 {
			select {
			case req := <-a.longRequests:
				if req.Domain != name || req.IP.SrcPort == previous || req.IP.DestAddr != "10.20.0.1" {
					t.Fatal(req.Domain, req.IP)
				}
				previous = req.IP.SrcPort
			case <-time.After(3 * time.Second):
				t.Fatal("missing domain authorization")
			}
		}
		select {
		case reply := <-bridge.l3.l3Tunnel.dataChan:
			ip := zctcpip.IPv4Packet(reply)
			if !validTransportPacket(ip) || ip.SourceIP().String() != addr.String() || binary.BigEndian.Uint16(reply[22:]) != 40001 || reply[28] != byte(i) {
				t.Fatal(reply)
			}
			if zctcpip.Checksum(ip.PseudoSum(), ip.Payload()) != [2]byte{} {
				t.Fatal("invalid UDP checksum")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("missing domain reply")
		}
	}
	if len(a.longRequests) != 0 {
		t.Fatal("repeated authentication")
	}
}

func TestTUNEchoSharedIP(t *testing.T) {
	b, server, _ := tunFixture(t)
	for _, name := range []string{"www.corp.test", "api.corp.test"} {
		ip, err := b.Lookup(t.Context(), name)
		if err != nil {
			t.Fatal(err)
		}
		p := tunSYN(0)[:28]
		p.SetTotalLength(28)
		p.SetProtocol(zctcpip.ICMP)
		copy(p.Payload(), []byte{8, 0, 0, 0, 0, 23, 0, 1})
		zctcpip.ICMPPacket(p.Payload()).ResetChecksum()
		rewriteIP(p, ip, false)
		if _, err = b.Write(p); err != nil {
			t.Fatal(err)
		}
		select {
		case req := <-server.longRequests:
			if req.Domain != name || req.IP.Protocol != 1 || req.IP.SrcPort != 0 || req.IP.DestPort != 0 {
				t.Fatal(req.Domain, req.IP)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("no ICMP authorization", name)
		}
		select {
		case reply := <-b.l3.l3Tunnel.dataChan:
			ipPacket := zctcpip.IPv4Packet(reply)
			if ipPacket.SourceIP().String() != ip.String() || reply[20] != 0 || binary.BigEndian.Uint16(reply[24:]) != 23 || zctcpip.Checksum(0, ipPacket.Payload()) != [2]byte{} {
				t.Fatal(reply)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("missing echo reply", name)
		}
	}
}

func TestTUNRelayHalfClose(t *testing.T) {
	pair := func() (*net.TCPConn, *net.TCPConn) {
		l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		a, err := net.DialTCP("tcp4", nil, l.Addr().(*net.TCPAddr))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { a.Close() })
		b, err := l.AcceptTCP()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { b.Close() })
		a.SetDeadline(time.Now().Add(2 * time.Second))
		b.SetDeadline(time.Now().Add(2 * time.Second))
		return a, b
	}
	app, left := pair()
	right, server := pair()
	done := make(chan struct{})
	go func() { relayTUN(t.Context(), left, right); close(done) }()
	for _, p := range []struct {
		src, dst *net.TCPConn
		msg      string
	}{{app, server, "request"}, {server, app, "response"}} {
		if _, err := io.WriteString(p.src, p.msg); err != nil {
			t.Fatal(err)
		}
		if err := p.src.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		if got, err := io.ReadAll(p.dst); err != nil || string(got) != p.msg {
			t.Fatal(string(got), err)
		}
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("did not release relay")
	}
}

func TestTUNCloseDuringHandshake(t *testing.T) {
	bridge, a, _ := tunFixture(t)
	if _, err := bridge.Write(tunSYN(8443)); err != nil {
		t.Fatal(err)
	}
	select {
	case req := <-a.longRequests:
		if req.AppID != "long" || req.IP.DestPort != 8443 {
			t.Fatal(req.AppID, req.IP)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("missing L3 auth")
	}
	if _, err := bridge.Write(tunSYN(443)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-bridge.wake: // do not ACK the SYN-ACK
	case <-time.After(3 * time.Second):
		t.Fatal("missing SYN-ACK")
	}
	done := make(chan struct{})
	go func() { bridge.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("half-open connection blocked shutdown")
	}
}

func TestTUNInterruptedHandshake(t *testing.T) {
	for _, stage := range []string{"auth", "ack"} {
		t.Run(stage, func(t *testing.T) {
			bridge, a, b := tunFixture(t)
			a.stallTCP.Store(stage == "auth")
			if _, err := bridge.Write(tunSYN(443)); err != nil {
				t.Fatal(err)
			}
			select {
			case <-a.shortRequests:
			case <-time.After(3 * time.Second):
				t.Fatal("no upstream request")
			}
			if stage == "auth" {
				bridge.cancel()
			} else {
				select {
				case <-bridge.wake:
				case <-time.After(3 * time.Second):
					t.Fatal("missing SYN-ACK")
				}
				bridge.client.switchLine(bridge.client.routes["g"], nodeLine{b.addr, b.addr})
			}
			done := make(chan struct{})
			go func() { bridge.wg.Wait(); close(done) }()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("handshake was not interrupted")
			}
		})
	}
}

func TestTUNExcludedAndUnassignedDestinations(t *testing.T) {
	bridge, a, _ := tunFixture(t)
	bridge.client.exclusions = map[string][]resourceAddress{
		"short":   {{Protocol: "tcp", Port: "440-445", Host: "10.20.0.0/24"}},
		"long":    {{Protocol: "all", Host: "10.20.0.1-10.20.0.9"}},
		"gateway": {{Protocol: "tcp", Host: "*.corp.test"}},
	}
	bridge.domains.Hosts["blocked.corp.test"] = nil
	bridge.domains.AllowIP = func(netip.Addr) bool { return false }
	for _, host := range []string{"blocked.corp.test", "api.corp.test", "www.corp.test"} {
		if _, err := bridge.Lookup(t.Context(), host); err == nil {
			t.Fatalf("accepted %s", host)
		}
	}
	ip, err := bridge.Lookup(t.Context(), "child.corp.test")
	if err != nil {
		t.Fatal(err)
	}
	unknown := tunSYN(443)
	rewriteIP(unknown, ip.Next(), false)
	excluded := tunSYN(443)
	rewriteIP(excluded, ip, false)
	for _, pkt := range []zctcpip.IPv4Packet{unknown, excluded, tunSYN(443), tunSYN(8443), tunSYN(80)} {
		if _, err := bridge.Write(pkt); err != nil {
			t.Fatal(err)
		}
	}
	if a.auth.Load() != 0 || bridge.stack.Stats().IP.PacketsReceived.Value() != 0 {
		t.Fatal("excluded packet reached a tunnel")
	}
}

func TestTUNAddressRotationAndExhaustion(t *testing.T) {
	b, _, _ := tunFixture(t)
	b.domains.Pool = netip.MustParsePrefix("198.18.0.0/30")
	hosts := []netip.Addr{netip.MustParseAddr("10.2.0.1"), netip.MustParseAddr("10.2.0.2")}
	b.domains.Hosts["www.corp.test"] = hosts
	var first netip.Addr
	for i := range 3 {
		ip, err := b.Lookup(t.Context(), "www.corp.test")
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			first = ip
		}
		if i == 2 && ip != first {
			t.Fatal("alias was replaced")
		}
		if target, ok := b.domains.target(ip); !ok || target.real != hosts[i%2] {
			t.Fatal(target)
		}
	}
	if _, err := b.Lookup(t.Context(), "other.corp.test"); err == nil {
		t.Fatal("reused live alias")
	}
	if target, _ := b.domains.target(first); target.real != hosts[0] {
		t.Fatal("overwrote original address")
	}
}
