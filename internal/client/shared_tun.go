package client

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/net/dns/dnsmessage"

	"uneasyconnect/internal/atrust"
	"uneasyconnect/internal/mappingdns"
	"uneasyconnect/internal/protocol"
	"uneasyconnect/internal/socks5"
	"uneasyconnect/internal/systemtun"
	"uneasyconnect/internal/vpn"
)

// The manager serializes device changes with tunMu. Packet and DNS handlers
// take only mu, and never hold it while dialing or configuring the OS.
type sharedTUN struct {
	settings   GatewaySettings
	self       netip.Addr
	link       systemtun.Link
	forward    *systemtun.Forwarder
	resolver   *mappingdns.Server
	unmap      func() error
	plan       systemtun.Plan
	done       chan struct{}
	members    map[string]*session
	identities map[string]unifiedIdentity

	mu      sync.RWMutex
	failure error
	online  map[string]*tunPeer
	scopes  map[string]*tunScope
	pool    netip.Prefix
	aliases map[netip.Addr]string
	names   map[string]netip.Addr
}

type tunNetwork interface {
	unifiedNetwork
	DialPacket(context.Context, string, string, netip.Addr, uint16) (net.Conn, error)
}

// A scope is retained through outages. It can prevent a competing match,
// but contains no dialer or upstream connection.
type tunScope struct {
	tcpOnly       bool
	plan          systemtun.Plan
	domains       []string
	pool          netip.Prefix
	rules         unifiedRules
	tcp           unifiedRank
	domainGrant   func(string, byte, uint16) bool
	packet        func(network, host string, port uint16) (known, allowed bool, next func() netip.Addr)
	learned       sync.Map
	pendingRoutes map[netip.Addr]bool // under Manager.tunMu
}

type tunPeer struct {
	*tunScope
	ctx     context.Context
	cancel  context.CancelFunc
	pending sync.WaitGroup
	failed  chan error
	network tunNetwork
	tcpDial socks5.ContextDialer
	allowed tcpGrant
	hosts   *vpn.HostResolver
}

func (s *tunScope) covers(ip netip.Addr) bool {
	_, learned := s.learned.Load(ip)
	return (s.plan.Contains(ip) || learned) && !s.pool.Contains(ip) && !s.rules.excluded(ip)
}

func (s *tunScope) packetRank(network, host string, port uint16) int {
	if s.tcpOnly {
		return 0
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if !s.covers(ip) {
			return 0
		}
		if s.packet != nil {
			if _, allowed, _ := s.packet(network, host, port); !allowed {
				return 0
			}
		}
		return resourceRank
	}
	if network == "udp" && s.packet != nil {
		if known, allowed, _ := s.packet(network, host, port); known {
			if !allowed {
				return 0
			}
			return max(resourceRank, s.domainRank(host))
		}
	}
	return s.domainRank(host)
}

func newTUNPeer(ctx context.Context, c vpnClient, cfg *Config, t *protocol.Tunnel, p systemtun.Plan, n tunNetwork, hosts map[string][]netip.Addr) (*tunPeer, error) {
	r := unifiedRules{manual: cfg.Hosts, gateway: hosts, dns: len(p.DNS) > 0, domains: p.Domains, exclude: slices.Clone(p.Bypass)}
	if p.Manual {
		r.include = p.Routes
	}
	r.underlay = p.Exclude
	scope := &tunScope{plan: p, rules: r, pendingRoutes: make(map[netip.Addr]bool)}
	policy := t.Policy
	if ac, ok := c.(*atrust.Client); ok {
		scope.domains, scope.pool = ac.SharedTUNNames(p)
		scope.packet = ac.PacketMatcher()
	} else if policy != nil {
		scope.domainGrant = policy.MatchesDomain
		scope.packet = func(network, host string, port uint16) (bool, bool, func() netip.Addr) {
			ip, err := netip.ParseAddr(host)
			proto := byte(17)
			if network == "icmp" {
				proto = 1
			}
			if err != nil {
				allowed := r.dnsRank(host) > 0 && policy.MatchesDomain(host, proto, port)
				return allowed, allowed, nil
			}
			return true, policy.AllowsDestination(ip, proto, port), nil
		}
	}
	match := func(host string, port uint16) bool {
		ip, err := netip.ParseAddr(host)
		return err == nil && scope.covers(ip) && (policy == nil || policy.AllowsDestination(ip, 6, port))
	}
	dial, allowed, rank, err := tcpRouting(c, t, n, r, match)
	if err != nil {
		return nil, err
	}
	scope.tcp = rank
	resolver, err := vpn.NewHostResolver(nil, policy, hosts)
	if err != nil {
		return nil, err
	}
	run, cancel := context.WithCancel(ctx)
	return &tunPeer{tunScope: scope, ctx: run, cancel: cancel, failed: make(chan error, 1), network: n, tcpDial: dial, allowed: allowed, hosts: resolver}, nil
}

func newSharedTUN(g GatewaySettings, ip netip.Addr) *sharedTUN {
	return &sharedTUN{settings: g, self: ip, done: make(chan struct{}), members: map[string]*session{}, identities: map[string]unifiedIdentity{}, online: map[string]*tunPeer{}, scopes: map[string]*tunScope{}, aliases: map[netip.Addr]string{}, names: map[string]netip.Addr{}}
}

// acquire pins this generation through the dial or DNS exchange. Established
// connections are closed by the member context, independently of other peers.
func (h *sharedTUN) acquire(host string, port uint16, rank func(*tunScope) int) *tunPeer {
	h.mu.RLock()
	defer h.mu.RUnlock()
	id, _ := selectRoute(h.settings, host, port, h.scopes, rank)
	peer := h.online[id]
	if peer == nil || peer.ctx.Err() != nil || h.failure != nil {
		return nil
	}
	peer.pending.Add(1)
	return peer
}

func (h *sharedTUN) dial(ctx context.Context, network, address string) (net.Conn, error) {
	target, err := netip.ParseAddrPort(address)
	if err != nil || !target.Addr().Is4() {
		return nil, socks5.ErrDenied
	}
	ip, port := target.Addr(), target.Port()
	host := ip.String()
	h.mu.RLock()
	if h.pool.Contains(ip) {
		host = h.aliases[ip]
	}
	h.mu.RUnlock()
	if host == "" {
		return nil, socks5.ErrDenied
	}
	alias := host != ip.String()
	keyPort := port
	if network != "tcp" {
		keyPort = 0
	}
	peer := h.acquire(host, keyPort, func(s *tunScope) int {
		if network == "tcp" {
			return s.tcp(host, port)
		}
		return s.packetRank(network, host, port)
	})
	if peer == nil {
		return nil, socks5.ErrDenied
	}
	defer peer.pending.Done()
	call, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(peer.ctx, cancel)
	defer stop()
	if !alias && !peer.covers(ip) {
		return nil, socks5.ErrDenied
	}
	var conn net.Conn
	switch network {
	case "tcp":
		if !peer.allowed(host, port) {
			return nil, socks5.ErrDenied
		}
		conn, err = peer.tcpDial.DialContext(call, "tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
	case "udp", "icmp":
		if peer.packetRank(network, host, port) == 0 {
			return nil, socks5.ErrDenied
		}
		if alias {
			ip, err = peer.resolve(call, network, host, port)
			if err != nil {
				return nil, socks5.ErrDenied
			}
			if network == "icmp" {
				host = ip.String()
			}
		}
		conn, err = peer.network.DialPacket(call, network, host, ip, port)
	default:
		return nil, socks5.ErrDenied
	}
	if err != nil {
		return nil, err
	}
	if call.Err() != nil || peer.ctx.Err() != nil {
		conn.Close()
		return nil, socks5.ErrDenied
	}
	return &unifiedConn{conn, context.AfterFunc(peer.ctx, func() { conn.Close() })}, nil
}

func (p *tunPeer) resolve(ctx context.Context, network, host string, port uint16) (netip.Addr, error) {
	// A domain-only L3 grant need not advertise an IP route. Enforce
	// manual ranges and exclusions before pinning its real destination.
	permit := func(ip netip.Addr) bool { return p.packetRank(network, ip.String(), port) > 0 }
	if network == "udp" && p.packet != nil {
		if known, allowed, next := p.packet(network, host, port); known && allowed {
			permit = p.rules.permits
			if len(p.rules.manual[host]) == 0 && next != nil {
				if ip := next(); permit(ip) {
					return ip, nil
				}
				return netip.Addr{}, socks5.ErrDenied
			}
		}
	}
	if len(p.rules.gateway[host]) > 0 {
		ip, err := p.hosts.Lookup(ctx, host)
		if err != nil || !permit(ip) {
			return netip.Addr{}, socks5.ErrDenied
		}
		return ip, nil
	}
	if p.rules.dnsRank(host) == 0 {
		return netip.Addr{}, socks5.ErrDenied
	}
	answers, err := p.network.LookupIPv4(ctx, host)
	if err != nil {
		return netip.Addr{}, err
	}
	for _, v := range answers {
		if ip, e := netip.ParseAddr(v); e == nil && ip.Is4() && permit(ip) {
			return ip, nil
		}
	}
	return netip.Addr{}, socks5.ErrDenied
}

func (s *tunScope) domainRank(host string) int {
	if len(s.rules.manual[host]) > 0 {
		return hostRank
	}
	if len(s.rules.gateway[host]) > 0 || matchesName(s.domains, host) {
		return resourceRank
	}
	return s.rules.dnsRank(host)
}

func matchesName(names []string, host string) bool {
	for _, n := range names {
		if n == host || strings.HasPrefix(n, ".") && strings.HasSuffix(host, n) {
			return true
		}
	}
	return false
}

// A DNS question has no service port. Preserve the name for explicit
// rules, aTrust grants and overlapping gateway DNS scopes. Otherwise two
// default VPN resolvers could tie before a unique port grant is considered.
func (h *sharedTUN) alias(host string, allocate, force bool) (netip.Addr, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if ip := h.names[host]; ip.IsValid() {
		return ip, true
	}
	match := force
	for key := range h.settings.Routes {
		name, _ := SplitNetworkRule(key)
		if name == host || strings.HasPrefix(name, "*.") && strings.HasSuffix(host, name[1:]) {
			match = true
			break
		}
	}
	dnsCandidates, granted := 0, false
	for _, scope := range h.scopes {
		if matchesName(scope.domains, host) {
			match = true
			break
		}
		if len(h.scopes) > 1 && scope.rules.dnsRank(host) > 0 {
			dnsCandidates++
			granted = granted || scope.domainGrant != nil && scope.domainGrant(host, 0, 0)
		}
	}
	match = match || dnsCandidates > 1 && granted
	if !match || !allocate || !h.pool.IsValid() {
		return netip.Addr{}, match
	}
	a := h.pool.Addr().As4()
	binary.BigEndian.PutUint32(a[:], binary.BigEndian.Uint32(a[:])+uint32(len(h.names))+1)
	ip := netip.AddrFrom4(a)
	if !h.pool.Contains(ip.Next()) {
		return netip.Addr{}, true
	}
	h.names[host], h.aliases[ip] = ip, host
	return ip, true
}

func (h *sharedTUN) dns(ctx context.Context, host, network string, query []byte, ipv4 bool) (netip.Addr, []byte, error) {
	if ip, matched := h.alias(host, ipv4, false); matched {
		if ipv4 && !ip.Is4() {
			return netip.Addr{}, nil, socks5.ErrDenied
		}
		return ip, nil, nil
	}
	peer := h.acquire(host, 0, func(s *tunScope) int { return s.domainRank(host) })
	if peer == nil {
		return netip.Addr{}, nil, socks5.ErrDenied
	}
	defer peer.pending.Done()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(peer.ctx, cancel)
	defer stop()
	if len(peer.rules.gateway[host]) > 0 {
		if !ipv4 {
			return netip.Addr{}, nil, nil
		}
		ip, err := peer.hosts.Lookup(ctx, host)
		if err == nil && h.overlap(ip, peer.tunScope) {
			return h.aliasAnswer(host)
		}
		return ip, nil, err
	}
	if peer.rules.dnsRank(host) > 0 {
		for _, addr := range peer.plan.DNS {
			answer, err := mappingdns.Exchange(ctx, query, network, netip.AddrPortFrom(addr, 53), peer.network.DialContext)
			if err == nil && ctx.Err() == nil {
				if ipv4 {
					var msg dnsmessage.Message
					if msg.Unpack(answer) == nil && !msg.Truncated {
						for _, rr := range msg.Answers {
							if a, ok := rr.Body.(*dnsmessage.AResource); ok && h.overlap(netip.AddrFrom4(a.A), peer.tunScope) {
								return h.aliasAnswer(host)
							}
						}
					}
				}
				return netip.Addr{}, answer, nil
			}
		}
	}
	return netip.Addr{}, nil, socks5.ErrDenied
}

// When two VPNs serve the same address, returning it directly would lose
// the DNS suffix that selected this member. Preserve the name for the flow.
func (h *sharedTUN) overlap(ip netip.Addr, selected *tunScope) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	for _, s := range h.scopes {
		if s != selected && s.covers(ip) {
			return true
		}
	}
	return false
}

func (h *sharedTUN) aliasAnswer(host string) (netip.Addr, []byte, error) {
	ip, _ := h.alias(host, true, true)
	if !ip.Is4() {
		return ip, nil, socks5.ErrDenied
	}
	return ip, nil, nil
}

func runSharedTUN(ctx context.Context, c vpnClient, cfg *Config, t *protocol.Tunnel, p systemtun.Plan, out io.Writer, ready func()) error {
	s := cfg.session
	resources, _ := c.Resources()
	hosts, domains, err := prepareTUNHosts(p, t.IP, routedGatewayHosts(p, t.IP, resources.Hosts), cfg.Hosts)
	if err != nil {
		return &stopReconnectError{err}
	}
	p.Mappings = domains
	if !p.Manual {
		p.MarkOptional(t.IP, hosts)
	}
	if t.Policy != nil {
		t.Policy.SetDNS(p.DNS)
	}
	n, err := vpn.New(t, p.DNS, hosts)
	if err != nil {
		return &stopReconnectError{err}
	}
	defer n.Close()
	peer, err := newTUNPeer(ctx, c, cfg, t, p, n, hosts)
	if err != nil {
		return &stopReconnectError{err}
	}
	defer peer.cancel()
	var name string
	return runTUNRuntime(ctx, c, t, p, hosts, out, func() {
		s.manager.mu.Lock()
		s.tunReady = true
		s.reportTunnel(name)
		s.manager.mu.Unlock()
		ready()
	}, tunRuntime{
		owner:     s,
		network:   n.Errors(),
		keepalive: newKeepaliveTimer(c),
		open: func(ip netip.Addr, _ systemtun.PacketTunnel, plan systemtun.Plan) (tunRuntimeSession, error) {
			iface, events, err := s.attachTUN(ctx, cfg, ip, peer)
			name = iface
			for _, event := range events {
				// Only this member's optional skips affect its displayed routes.
				if event.Action != "skip" || p.Contains(event.Prefix.Addr()) {
					plan.Report(event)
				}
			}
			return tunRuntimeSession{iface, func() error { s.offlineTUN(peer); return nil }, peer.failed}, err
		},
		addRoute:    func(_ string, ip netip.Addr) error { return s.learnTUN(peer, ip, true) },
		removeRoute: func(_ string, ip netip.Addr) error { return s.learnTUN(peer, ip, false) },
	})
}
