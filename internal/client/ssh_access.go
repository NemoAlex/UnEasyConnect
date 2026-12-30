package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"

	"uneasyconnect/internal/socks5"
	"uneasyconnect/internal/sshtransport"
	"uneasyconnect/internal/systemtun"
)

// Keep the local policy separate from the SSH session. Offline shared peers
// retain a matcher but never a client or credentials.
type sshRules struct {
	targets         GatewaySettings
	global          bool
	routes, exclude []netip.Prefix
	domains         []string
	hosts           map[string][]netip.Addr
}

func (c *profileValidator) applySSHNetwork(raw Profile, diagnostic string) error {
	if diagnostic == "login" || diagnostic == "probe" {
		return nil
	}
	if diagnostic != "" && diagnostic != "routes" {
		return errors.New("独立 SSH 仅支持 debug login 和 routes")
	}
	if err := c.applyHosts(raw); err != nil {
		return err
	}
	if raw.Network.DNS.Mode != "" && raw.Network.DNS.Mode != "disabled" {
		return errors.New("SSH 域名由远端解析，请禁用 VPN DNS 并在分流规则中填写域名")
	}
	r := raw.Network.Routes
	rules := sshRules{hosts: c.Hosts, targets: GatewaySettings{Routes: make(map[string]string)}}
	switch r.Mode {
	case "global":
		rules.global = true
	case "manual":
		if len(r.Include) == 0 && c.known("network.routes.include") {
			return errors.New("SSH 请至少填写一个目标 IP、网段或域名")
		}
		for _, value := range r.Include {
			target, port := SplitNetworkRule(value)
			if strings.HasSuffix(value, ":") {
				return errors.New("SSH 分流端口不能为空")
			}
			key, err := NetworkRuleKey(target, port)
			if err != nil {
				return err
			}
			rules.targets.Routes[key] = "ssh"
			name, _ := SplitNetworkRule(key)
			if prefix, e := parseExclusion(name); e == nil {
				if !slices.Contains(rules.routes, prefix) {
					rules.routes = append(rules.routes, prefix)
				}
			} else {
				rules.domains = append(rules.domains, strings.TrimPrefix(name, "*"))
			}
		}
	default:
		if !c.known("network.routes.mode") {
			return nil
		}
		if c.Mode != "socks" || r.Mode != "" {
			return errors.New("SSH 无下发路由，请选择自定义或全局代理")
		}
		rules.global = true
	}
	if rules.global {
		rules.routes = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	}
	for _, v := range r.Exclude {
		prefix, err := parseExclusion(v)
		if err != nil {
			return err
		}
		rules.exclude = append(rules.exclude, prefix)
	}
	for name := range rules.hosts {
		rules.domains = append(rules.domains, name)
	}
	slices.Sort(rules.domains)
	rules.domains = slices.Compact(rules.domains)
	c.sshRules = rules
	return nil
}

// A mapping changes the destination, never the permission to dial it.
func (r sshRules) target(host string, port uint16) (string, bool) {
	if ips := r.hosts[host]; len(ips) > 0 {
		host = ips[0].String()
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if systemtun.IsReserved(ip) || contains(r.exclude, ip) {
			return "", false
		}
	}
	if !r.global && r.targets.ownerFor(host, port) == "" {
		return "", false
	}
	return host, true
}

func (r sshRules) allowed(host string, port uint16) bool {
	_, ok := r.target(host, port)
	return ok
}

func (r sshRules) rank(host string, port uint16) int {
	allowed := r.allowed(host, port)
	if len(r.hosts[host]) > 0 {
		if allowed {
			return hostRank
		}
		// Match unifiedRules.rank even in offline snapshots. An unusable
		// mapping outranks resources and DNS, but not a usable mapping.
		return hostRank - 1
	}
	if allowed {
		return resourceRank
	}
	return 0
}

type sshAccess struct {
	sshRules
	dial socks5.ContextDialer
}

func (a sshAccess) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := unifiedTarget(address)
	if err != nil || network != "tcp" {
		return nil, socks5.ErrDenied
	}
	target, allowed := a.target(host, port)
	if !allowed {
		return nil, socks5.ErrDenied
	}
	return a.dial.DialContext(ctx, "tcp", net.JoinHostPort(target, fmt.Sprint(port)))
}

func runSSHAccess(ctx context.Context, cfg *Config, client *sshtransport.Client, out io.Writer, ready func()) error {
	a := sshAccess{cfg.sshRules, client}
	switch cfg.Mode {
	case "login":
		fmt.Fprintln(out, "SSH 认证成功")
		return nil
	case "connect", "plan":
		return a.runTUN(ctx, cfg, client.FirstHop(), out, ready)
	case "unified_socks":
		if err := cfg.session.joinUnified(cfg); err != nil {
			return &stopReconnectError{err}
		}
		hub := cfg.session.hub
		defer hub.publishRanked(ctx, cfg.unifiedOwner(), a, a.allowed, a.rank)()
		fmt.Fprintln(out, "SSH 隧道已连接，SOCKS5共享端口:", cfg.Listen)
		ready()
		return waitOnline(ctx, out, &keepaliveTimer{}, onlineEvents{hub: hub})
	case "socks":
		ln, err := net.Listen("tcp", cfg.Listen)
		if err != nil {
			return &stopReconnectError{err}
		}
		defer ln.Close()
		if err := cfg.session.reserveListener(ln.Addr().String()); err != nil {
			return &stopReconnectError{err}
		}
		cfg.Listen = ln.Addr().String()
		if !cfg.sources["network.socks_listen"].Present() {
			fmt.Fprintln(out, "SSH 隧道已连接，SOCKS5独立端口:", cfg.Listen)
		}
		ready()
		return socks5.ServeTCP(ctx, ln, a)
	default:
		return errors.New("SSH 接入模式不支持")
	}
}

func (a sshAccess) runTUN(ctx context.Context, cfg *Config, first netip.Addr, out io.Writer, ready func()) error {
	s := cfg.session
	// There is no VPN-assigned address. Keep the interface address outside
	// the shared alias pool and away from the first hop.
	self := netip.MustParseAddr("198.19.255.254")
	if self == first {
		self = self.Prev()
	}
	p := systemtun.Plan{Manual: true, Routes: a.routes, Bypass: a.exclude}
	if first.Is4() {
		p.Exclude = []netip.Addr{first}
	}
	if len(p.Routes) > 0 {
		var err error
		p, err = s.finalizeTUNPlan(ctx, self, p)
		if err != nil {
			return err
		}
	}
	// For domain-only profiles the shared device adds the alias pool before
	// normalizing the union. No real address range needs to be captured.
	scope := &tunScope{tcpOnly: true, plan: p, tcp: a.rank, domains: a.domains, rules: unifiedRules{manual: a.hosts, exclude: a.exclude, underlay: p.Exclude}}
	if cfg.Mode == "plan" {
		fmt.Fprintln(out, "SSH TCP 路由:", p.Routes, "域名:", a.domains)
		return nil
	}
	run, cancel := context.WithCancel(ctx)
	defer cancel()
	peer := &tunPeer{tunScope: scope, ctx: run, cancel: cancel, failed: make(chan error, 1), tcpDial: a, allowed: a.allowed}
	name, events, err := s.attachTUN(ctx, cfg, self, peer)
	for _, event := range events {
		reportRoute(ctx, event)
	}
	if err != nil {
		return &stopReconnectError{err}
	}
	defer s.offlineTUN(peer)
	s.manager.mu.Lock()
	s.tunReady = true
	s.reportTunnel(name)
	s.manager.mu.Unlock()
	fmt.Fprintln(out, "SSH 隧道已连接，系统 TUN (TCP):", name)
	ready()
	return waitOnline(ctx, out, &keepaliveTimer{}, onlineEvents{link: peer.failed})
}
