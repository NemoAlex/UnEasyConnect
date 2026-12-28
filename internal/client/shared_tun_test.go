package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"uneasyconnect/internal/mappingdns"
	"uneasyconnect/internal/protocol"
	"uneasyconnect/internal/socks5"
	"uneasyconnect/internal/systemtun"
	"uneasyconnect/internal/vpn"
)

type sharedTestLink struct {
	testRouteLink
	ip                     netip.Addr
	transport              systemtun.PacketTunnel
	plan                   systemtun.Plan
	address                netip.AddrPort
	opens, updates, closes int
	reject                 error
}

func (l *sharedTestLink) open(ip netip.Addr, t systemtun.PacketTunnel, p systemtun.Plan) (systemtun.Link, error) {
	l.opens++
	l.ip, l.transport, l.plan = ip, t, p
	return l, nil
}
func (l *sharedTestLink) Update(p systemtun.Plan) error {
	if l.reject != nil {
		return l.reject
	}
	l.updates++
	l.plan = p
	return nil
}
func (l *sharedTestLink) MapDNS(addr netip.AddrPort) (func() error, error) {
	l.address = addr
	return func() error { l.address = netip.AddrPort{}; return nil }, nil
}
func (l *sharedTestLink) Close() error {
	l.closes++
	return l.transport.Close()
}

// Model the OS side with a second TCP/IP stack. The device sees IPv4
// packets, including the complete TCP handshake, rather than direct dials.
type forwardPackets struct{ systemtun.PacketTunnel }

func (p forwardPackets) Read(b []byte) (int, error) {
	data, e := protocol.ReadPacketInto(p, b)
	return len(data), e
}
func (p forwardPackets) Write(b []byte) (int, error) { return len(b), p.WritePacket(b) }

func sharedLookup(t *testing.T, link *sharedTestLink, host string) netip.Addr {
	t.Helper()
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: 10}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(host + "."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	wire, _ := q.Pack()
	reply, err := mappingdns.Exchange(t.Context(), wire, "udp", link.address, (&net.Dialer{}).DialContext)
	var msg dnsmessage.Message
	if err != nil || msg.Unpack(reply) != nil || len(msg.Answers) != 1 {
		t.Fatal(host, err, msg.Header)
	}
	return netip.AddrFrom4(msg.Answers[0].Body.(*dnsmessage.AResource).A)
}

func TestSharedTUNEndToEnd(t *testing.T) {
	var a, b, leases, releases atomic.Int32
	link := new(sharedTestLink)
	m := &Manager{GatewaySettingsPath: writeConfig(t, `routes:
  - {target: 10.2.0.0/25, profile: office}
  - {target: 10.2.0.7, port: 443, profile: lab}
  - {target: same.example, port: 443, profile: lab}
`)}
	m.AcquireTUN = func(context.Context) (systemtun.Backend, func(), error) {
		leases.Add(1)
		return link.open, func() { releases.Add(1) }, nil
	}
	start := func(id, user string, counter *atomic.Int32) func() {
		t.Helper()
		server := unifiedGateway(t, user, counter)
		path := filepath.Join(t.TempDir(), id+".yaml")
		if err := os.WriteFile(path, []byte(fmt.Sprintf(`vpn: {protocol: atrust, server: '%s', username: %s, password: example, atrust: {auth_domain: lab}}
connection: {reconnect: false, tls: {verify: false}}
network: {mode: tun, dns: {mode: auto}}
`, server, user)), 0600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
		t.Cleanup(cancel)
		ready, done := make(chan bool, 2), make(chan error, 1)
		go func() {
			done <- m.Connect(ctx, path, io.Discard, func(ok bool, _ string) {
				if ok {
					ready <- true
				}
			})
		}()
		select {
		case <-ready:
		case err := <-done:
			t.Fatalf("starting %s: %v", id, err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		return func() {
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Error(err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("TUN shutdown blocked")
			}
		}
	}
	stopA := start("office", "demo", &a)
	stopB := start("lab", "other", &b)
	if link.opens != 1 || link.updates != 1 || !link.plan.Contains(netip.MustParseAddr("10.4.5.3")) {
		t.Fatal("expected one merged link", link.opens, link.updates, link.plan)
	}
	local, err := vpn.New(&protocol.Tunnel{IP: link.ip, PacketConn: forwardPackets{link.transport}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	dial := func(addr string, ok bool) net.Conn {
		t.Helper()
		// Includes an upstream TLS handshake before the local SYN-ACK.
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		conn, err := local.DialContext(ctx, "tcp", addr)
		if ok != (err == nil) || errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("dial %s: %v", addr, err)
		}
		return conn
	}
	echo := func(c net.Conn) {
		t.Helper()
		c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Write([]byte("ping")); err != nil {
			t.Fatal(err)
		}
		var b [4]byte
		if _, err := io.ReadFull(c, b[:]); err != nil || string(b[:]) != "ping" {
			t.Fatal(err, b)
		}
	}
	keep := dial("10.2.0.8:443", true)
	defer keep.Close()
	echo(keep)
	addr := sharedLookup(t, link, "same.example")
	for _, dst := range []string{"10.2.0.7:443", addr.String() + ":443"} {
		c := dial(dst, true)
		echo(c)
		c.Close()
	}
	dial("10.2.0.200:443", false)
	dial("10.2.0.7:80", false)
	if a.Load() != 1 || b.Load() != 2 {
		t.Fatal("wrong gateway", a.Load(), b.Load())
	}
	stopB()
	if leases.Load() != 1 || releases.Load() != 0 || link.closes != 0 || link.plan.Contains(netip.MustParseAddr("10.4.5.3")) {
		t.Fatal("wrong device state on leave")
	}
	echo(keep)
	dial("10.2.0.7:443", false)
	dial(addr.String()+":443", false)
	if a.Load() != 1 {
		t.Fatal("fell through to wrong gateway")
	}
	keep.Close()
	stopA()
	if releases.Load() != 1 || link.opens != 1 || link.closes != 1 || link.address.IsValid() || m.tun != nil {
		t.Fatal("link leak")
	}
}

type echoPeer struct{ calls atomic.Int32 }

func (p *echoPeer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	p.calls.Add(1)
	a, b := net.Pipe()
	go func() { defer b.Close(); io.Copy(b, b) }()
	return a, nil
}
func (p *echoPeer) DialPinned(ctx context.Context, addr string, ip netip.Addr) (net.Conn, error) {
	return p.DialContext(ctx, "tcp", addr)
}
func (p *echoPeer) LookupIPv4(context.Context, string) ([]string, error) {
	return nil, socks5.ErrDenied
}
func (p *echoPeer) DialPacket(ctx context.Context, network, host string, ip netip.Addr, port uint16) (net.Conn, error) {
	return p.DialContext(ctx, network, host)
}

func TestSharedTUNUDPAndRetry(t *testing.T) {
	m := &Manager{GatewaySettingsPath: writeConfig(t, `routes:
  - {target: 10.0.0.0/8,profile: a}
  - {target: 10.20.0.7,port: 53,profile: b}
`)}
	s := testSession(t, m, "a.yaml")
	cfg := Config{Mode: "connect", profilePath: s.label}
	if err := s.configureNetwork(&cfg); err != nil {
		t.Fatal(err)
	}
	link := new(sharedTestLink)
	s.openTUN = link.open
	ip := netip.MustParseAddr
	localIP := ip("192.0.2.1")
	start := func(c *session, cfg *Config, cidr string) (*tunPeer, error) {
		p := systemtun.Plan{Routes: []netip.Prefix{netip.MustParsePrefix(cidr)}}
		peer, err := newTUNPeer(t.Context(), nil, cfg, &protocol.Tunnel{}, p, &echoPeer{}, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = c.attachTUN(t.Context(), cfg, localIP, peer)
		return peer, err
	}
	a, err := start(s, &cfg, "10.20.0.0/16")
	if err != nil {
		t.Fatal(err)
	}
	local, err := vpn.New(&protocol.Tunnel{IP: localIP, PacketConn: forwardPackets{link.transport}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	udp, err := local.DialContext(t.Context(), "udp", "10.20.0.7:53")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	udp.SetDeadline(time.Now().Add(3 * time.Second))
	for _, data := range []string{"udp-test", "second"} {
		if _, err := udp.Write([]byte(data)); err != nil {
			t.Fatal(err)
		}
		var buf [128]byte
		if n, err := udp.Read(buf[:]); err != nil || string(buf[:n]) != data {
			t.Fatal("udp", err, n)
		}
	}
	if a.network.(*echoPeer).calls.Load() != 1 {
		t.Fatal("unbound UDP flow")
	}
	s2 := testSession(t, m, "b.yaml")
	cfg2 := Config{Mode: "connect", profilePath: s2.label}
	if err := s2.configureNetwork(&cfg2); err != nil {
		t.Fatal(err)
	}
	link.reject = errors.New("simulated update failure")
	b, err := start(s2, &cfg2, "10.30.0.0/16")
	b.cancel()
	if !errors.Is(err, link.reject) || len(m.tun.members) != 1 || m.tun.plan.Contains(ip("10.30.0.1")) {
		t.Fatal(err)
	}
	link.reject = nil
	s.offlineTUN(a)
	s.beginRetry()
	if _, err := m.tun.dial(t.Context(), "udp", "10.20.0.7:53"); !errors.Is(err, socks5.ErrDenied) {
		t.Fatal("offline dial", err)
	}
	a, err = start(s, &cfg, "10.21.0.0/16")
	if err != nil || link.opens != 1 || link.plan.Contains(ip("10.20.0.7")) {
		t.Fatal("refresh", err)
	}
	if err := s.learnTUN(a, ip("10.23.0.7"), true); err != nil || !link.plan.Contains(ip("10.23.0.7")) {
		t.Fatal("learn", err)
	}
	if err := s.learnTUN(a, ip("10.23.0.7"), false); err != nil || link.plan.Contains(ip("10.23.0.7")) {
		t.Fatal("expire", err)
	}
	s.offlineTUN(a)
	if err := s.leaveTUN(); err != nil || link.closes != 1 {
		t.Fatal(err)
	}
}

func TestSharedTUNFailedRollbackKeepsReservation(t *testing.T) {
	m := new(Manager)
	a, other := testSession(t, m, "a"), testSession(t, m, "other")
	link := new(sharedTestLink)
	a.settings, a.routeOwner, a.openTUN = &GatewaySettings{}, "a", link.open
	plan := systemtun.Plan{Routes: []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16")}}
	peer, err := newTUNPeer(t.Context(), nil, &Config{}, &protocol.Tunnel{}, plan, new(echoPeer), nil)
	if err != nil {
		t.Fatal(err)
	}
	self := netip.MustParseAddr("192.0.2.1")
	if _, _, err := a.attachTUN(t.Context(), &Config{}, self, peer); err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("10.2.0.8")
	link.reject = &systemtun.RouteRollbackError{Err: errors.New("rollback failed")}
	if err := a.learnTUN(peer, ip, true); !errors.Is(err, link.reject) {
		t.Fatal(err)
	}
	if peer.covers(ip) || a.plan.Contains(ip) || other.protect(ip) == nil {
		t.Fatal("published or released a route whose rollback failed")
	}
	link.reject = nil
	if err := a.learnTUN(peer, ip.Next(), true); err == nil {
		t.Fatal("broken link accepted another dynamic route")
	}
	a.offlineTUN(peer)
	if err := a.leaveTUN(); err != nil {
		t.Fatal(err)
	}
	if link.closes != 1 || other.protect(ip) != nil {
		t.Fatal("stale reservation after device teardown")
	}
}

type udpGrant struct {
	protocol.RoutePolicy
	port uint16
}

func (g udpGrant) AllowsDestination(_ netip.Addr, proto byte, port uint16) bool {
	return proto == 17 && port == g.port
}

func (udpGrant) TCPMatcher() func(string, uint16) bool {
	return func(string, uint16) bool { return false }
}

func TestSharedTUNOverlappingUDP(t *testing.T) {
	h := newSharedTUN(GatewaySettings{}, netip.MustParseAddr("192.0.2.10"))
	plan := systemtun.Plan{Routes: []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16")}}
	for id, port := range map[string]uint16{"a": 53, "b": 123} {
		tunnel := &protocol.Tunnel{Policy: udpGrant{port: port}}
		p, err := newTUNPeer(t.Context(), nil, &Config{}, tunnel, plan, new(echoPeer), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer p.cancel()
		h.scopes[id], h.online[id] = p.tunScope, p
	}
	for _, port := range []string{"53", "123"} {
		c, err := h.dial(t.Context(), "udp", "10.1.1.1:"+port)
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
	}
	h.settings.Routes = map[string]string{"10.1.1.1": "a"}
	if _, err := h.dial(t.Context(), "udp", "10.1.1.1:123"); !errors.Is(err, socks5.ErrDenied) {
		t.Fatal("explicit rule bypassed the gateway's port restriction", err)
	}
	for id, p := range h.online {
		if n := p.network.(*echoPeer).calls.Load(); n != 1 {
			t.Fatal(id, n)
		}
	}
}

type domainGrant struct {
	protocol.RoutePolicy
	port uint16
}

func (g domainGrant) MatchesDomain(host string, proto byte, port uint16) bool {
	return host == "git.corp.test" && (proto == 0 || proto == 6 && port == g.port)
}
func (g domainGrant) TCPMatcher() func(string, uint16) bool {
	return func(host string, port uint16) bool { return g.MatchesDomain(host, 6, port) }
}

func TestSharedTUNDomainGrantPrecedesDefaultDNS(t *testing.T) {
	h := newSharedTUN(GatewaySettings{}, netip.MustParseAddr("192.0.2.10"))
	h.pool = netip.MustParsePrefix("198.18.0.0/24")
	plan := systemtun.Plan{DNS: []netip.Addr{netip.MustParseAddr("10.0.0.53")}}
	for id, port := range map[string]uint16{"a": 22, "b": 443} {
		tunnel := &protocol.Tunnel{Policy: domainGrant{port: port}}
		p, err := newTUNPeer(t.Context(), nil, &Config{}, tunnel, plan, new(echoPeer), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer p.cancel()
		h.scopes[id], h.online[id] = p.tunScope, p
	}
	alias, _, err := h.dns(t.Context(), "git.corp.test", "udp", nil, true)
	if err != nil || !h.pool.Contains(alias) {
		t.Fatal("DNS lost the gateway grant before port matching", alias, err)
	}
	for id, port := range map[string]string{"a": "22", "b": "443"} {
		c, err := h.dial(t.Context(), "tcp", net.JoinHostPort(alias.String(), port))
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
		if h.online[id].network.(*echoPeer).calls.Load() != 1 {
			t.Fatal("wrong VPN selected", id, port)
		}
	}
	if _, _, err := h.dns(t.Context(), "unknown.corp.test", "udp", nil, true); !errors.Is(err, socks5.ErrDenied) {
		t.Fatal("unrelated default resolvers should still conflict", err)
	}
}

type splitDNSPeer struct {
	echoPeer
	answer netip.Addr
}

func (p *splitDNSPeer) DialContext(_ context.Context, network, addr string) (net.Conn, error) {
	if network != "udp" || addr != "10.0.0.53:53" {
		return nil, socks5.ErrDenied
	}
	p.calls.Add(1)
	conn, server := net.Pipe()
	go func() {
		defer server.Close()
		var buf [512]byte
		n, err := server.Read(buf[:])
		var msg dnsmessage.Message
		if err != nil || msg.Unpack(buf[:n]) != nil || len(msg.Questions) != 1 {
			return
		}
		msg.Response = true
		msg.Answers = []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: msg.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET},
			Body:   &dnsmessage.AResource{A: p.answer.As4()},
		}}
		wire, _ := msg.Pack()
		server.Write(wire)
	}()
	return conn, nil
}

func TestSharedTUNSplitDNSWithIdenticalServers(t *testing.T) {
	h := newSharedTUN(GatewaySettings{}, netip.MustParseAddr("192.0.2.1"))
	for i, domain := range []string{"corp.test", "lab.corp.test"} {
		p := systemtun.Plan{DNS: []netip.Addr{netip.MustParseAddr("10.0.0.53")}, Domains: []string{domain}}
		n := &splitDNSPeer{answer: netip.AddrFrom4([4]byte{10, byte(i + 1), 0, 7})}
		peer, err := newTUNPeer(t.Context(), nil, &Config{}, &protocol.Tunnel{}, p, n, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer peer.cancel()
		h.online[domain], h.scopes[domain] = peer, peer.tunScope
	}
	dns, err := mappingdns.StartRouter(t.Context(), h.dns)
	if err != nil {
		t.Fatal(err)
	}
	defer dns.Close()
	link := &sharedTestLink{address: dns.Address()}
	for domain, peer := range h.online {
		if got := sharedLookup(t, link, "git."+domain); got != peer.network.(*splitDNSPeer).answer {
			t.Fatal(domain, got)
		}
	}
	// An offline, more specific suffix cannot fall back to the parent.
	h.mu.Lock()
	delete(h.online, "lab.corp.test")
	h.mu.Unlock()
	if _, _, err := h.dns(t.Context(), "git.lab.corp.test", "udp", nil, true); !errors.Is(err, socks5.ErrDenied) ||
		h.online["corp.test"].network.(*splitDNSPeer).calls.Load() != 1 {
		t.Fatal("rerouted an offline query", err)
	}
}

func TestSharedTUNDoesNotRegisterProxyNames(t *testing.T) {
	h := newSharedTUN(GatewaySettings{Routes: map[string]string{"proxy.example:443": "proxy"}}, netip.MustParseAddr("192.0.2.1"))
	p := systemtun.Plan{Routes: []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16")}}
	plan, pool, err := h.union(map[string]*session{"office": {}}, map[string]*tunScope{"office": {plan: p}})
	if err != nil || pool.IsValid() || len(plan.Mappings) != 0 {
		t.Fatal(err, plan.Mappings, pool)
	}
}

func TestNetworkTUNOwnership(t *testing.T) {
	path := writeConfig(t, `routes:
  - {target: 10.20.0.0/16, profile: a}
  - {target: 10.20.1.0/24, profile: b}
  - {target: 10.20.1.5, profile: a}
  - {target: 10.20.1.8, port: 443, profile: a}
  - {target: 10.30.0.0/16, profile: offline}
  - {target: 10.40.0.0/16, profile: a}
  - {target: "*.corp.example", profile: a}
  - {target: git.corp.example, port: 443, profile: b}
`)
	ip := netip.MustParseAddr
	for _, order := range []string{"ab", "ba"} {
		m := &Manager{GatewaySettingsPath: path}
		link := new(sharedTestLink)
		peers := map[string]*tunPeer{}
		for _, id := range order {
			name := string(id)
			s := testSession(t, m, name+".yaml")
			hosts := map[string][]netip.Addr{"git.corp.example": {ip("10.20.1.2")}, name + ".example": {ip("10.20.1.4")}}
			cfg := Config{Mode: "connect", profilePath: s.label, Hosts: hosts}
			if err := s.configureNetwork(&cfg); err != nil {
				t.Fatal(err)
			}
			p, err := systemtun.Normalize(systemtun.Plan{Routes: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16"), netip.MustParsePrefix("10.30.0.0/16")}, Bypass: []netip.Prefix{netip.MustParsePrefix("10.20.1.7/32")}, Mappings: []string{"git.corp.example", name + ".example"}})
			if err != nil {
				t.Fatal(err)
			}
			peer, err := newTUNPeer(t.Context(), nil, &cfg, &protocol.Tunnel{}, p, new(echoPeer), hosts)
			if err != nil {
				t.Fatal(err)
			}
			s.openTUN = link.open
			if _, _, err := s.attachTUN(t.Context(), &cfg, ip("192.0.2.1"), peer); err != nil {
				t.Fatal(err)
			}
			peers[name] = peer
		}
		check := func(addr, owner string) {
			t.Helper()
			var count int32
			if owner != "" {
				count = peers[owner].network.(*echoPeer).calls.Load()
			}
			c, err := m.tun.dial(t.Context(), "tcp", addr)
			if c != nil {
				c.Close()
			}
			if (err == nil) != (owner != "") || owner != "" && peers[owner].network.(*echoPeer).calls.Load() != count+1 {
				t.Fatal(order, addr, owner, err)
			}
		}
		for addr, owner := range map[string]string{"10.20.2.1:443": "a", "10.20.1.3:443": "b", "10.20.1.5:80": "a", "10.20.1.7:80": "", "10.20.1.8:443": "a", "10.20.1.8:80": "b", "10.30.0.1:80": "", "10.40.0.1:80": ""} {
			check(addr, owner)
		}
		git := sharedLookup(t, link, "git.corp.example")
		check(git.String()+":443", "b")
		check(git.String()+":22", "a")
		a, b := sharedLookup(t, link, "a.example"), sharedLookup(t, link, "b.example")
		if a == b || a == ip("10.20.1.4") {
			t.Fatal("lost static domain ownership")
		}
		check(a.String()+":80", "a")
		check(b.String()+":80", "b")
		for name, peer := range peers {
			s := m.tun.members[name]
			s.offlineTUN(peer)
			if err := s.leaveTUN(); err != nil {
				t.Fatal(err)
			}
		}
	}
}
