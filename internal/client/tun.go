package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"uneasyconnect/internal/atrust"
	diag "uneasyconnect/internal/diagnostic"
	"uneasyconnect/internal/protocol"
	"uneasyconnect/internal/systemtun"
)

func underlayIPs(ctx context.Context, raw string) ([]netip.Addr, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	host := u.Hostname()
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip}, nil
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
	if err != nil {
		return nil, fmt.Errorf("resolve underlay endpoint: %w", err)
	}
	return ips, nil
}

// SOCKS and manual routes need no gateway ACL. Keep automatic routes strict.
func networkResources(c vpnClient, autoRoutes bool) (protocol.Resources, error) {
	if !autoRoutes {
		if provider, ok := c.(interface{ AssignedDNS() ([]netip.Addr, error) }); ok {
			dns, err := provider.AssignedDNS()
			return protocol.Resources{DNS: dns}, err
		}
	}
	return c.Resources()
}

func parseExclusion(s string) (netip.Prefix, error) {
	if ip, err := netip.ParseAddr(s); err == nil && ip.Is4() {
		return netip.PrefixFrom(ip, 32), nil
	}
	if p, err := netip.ParsePrefix(s); err == nil && p.Addr().Is4() {
		return p.Masked(), nil
	}
	return netip.Prefix{}, fmt.Errorf("tun_routes.exclude requires IPv4 addresses or CIDRs")
}

func tunPlan(ctx context.Context, c vpnClient, routes, dns, domains, exclude, underlay string, sshFirstHop ...netip.Addr) (systemtun.Plan, error) {
	var p systemtun.Plan
	p.Manual = routes != "auto"
	var resources protocol.Resources
	if !p.Manual || dns == "auto" {
		var err error
		resources, err = networkResources(c, !p.Manual)
		if err != nil {
			return p, err
		}
	}
	if !p.Manual {
		p.Routes = resources.Routes
		p.Bypass = resources.Bypass
	} else {
		var err error
		p.Routes, err = systemtun.ParsePrefixes(routes)
		if err != nil {
			return p, err
		}
	}
	if dns == "auto" {
		for _, ip := range resources.DNS {
			if !systemtun.IsReserved(ip) {
				p.DNS = append(p.DNS, ip)
			}
		}
	} else {
		for _, v := range strings.Split(dns, ",") {
			if v == "" {
				continue
			}
			ip, err := netip.ParseAddr(strings.TrimSpace(v))
			if err != nil {
				return p, err
			}
			p.DNS = append(p.DNS, ip)
		}
	}
	if domains != "" {
		p.Domains = strings.Split(domains, ",")
	}
	var err error
	p.Exclude, err = underlayIPs(ctx, underlay)
	if err != nil {
		return p, err
	}
	// The SOCKS listener is local for SSH. Protect the actual first hop too.
	p.Exclude = append(p.Exclude, sshFirstHop...)
	for _, v := range strings.Split(exclude, ",") {
		if strings.TrimSpace(v) == "" {
			continue
		}
		prefix, err := parseExclusion(strings.TrimSpace(v))
		if err != nil {
			return p, err
		}
		// User exclusions, including /32, are ordinary bypasses. Exclude
		// identifies VPN endpoints that must stay on the underlying network.
		p.Bypass = append(p.Bypass, prefix)
	}
	if ac, ok := c.(*atrust.Client); ok {
		if err := ac.PlanTUN(&p, dns != ""); err != nil {
			return p, err
		}
	}
	return systemtun.Normalize(p)
}

// Include the actual gateway sockets before checking host routes. DNS may
// have rotated between planning and opening the control connection.
func (s *session) finalizeTUNPlan(ctx context.Context, self netip.Addr, p systemtun.Plan) (systemtun.Plan, error) {
	var conflict systemtun.RouteEvent
	p.Report = func(event systemtun.RouteEvent) { conflict = event }
	p, err := s.excludeEndpoints(p)
	p.Report = nil
	if len(p.Guarded) != 0 && (err != nil || slices.Contains(p.Guarded, self)) {
		if err == nil {
			conflict = systemtun.RouteEvent{Prefix: netip.PrefixFrom(self, 32), Action: "failed", Reason: "self", Guarded: true}
		}
		reportRoute(ctx, conflict)
		diag.Printf(ctx, "easyconnect.policy result=failed reason=restricted_route")
		return p, &stopReconnectError{guardedRouteError(p, conflict)}
	}
	return p, err
}

type tunRuntimeSession struct {
	name   string
	close  func() error
	errors <-chan error
}
type tunRuntime struct {
	owner       *session
	peers       []peerBypass
	skipped     map[netip.Addr]bool
	notices     chan string
	open        func(netip.Addr, systemtun.PacketTunnel, systemtun.Plan) (tunRuntimeSession, error)
	hosts       func(context.Context, vpnClient, *protocol.Tunnel, string, systemtun.Plan, map[string][]netip.Addr) (func() error, <-chan error, error)
	addRoute    func(string, netip.Addr) error
	removeRoute func(string, netip.Addr) error
	keepalive   keepaliveTimer
}

type learnedRoute struct {
	retry    time.Time
	retained bool // Borrowed routes remain reserved until the link closes.
}
type learnedRoutes map[netip.Addr]learnedRoute

var errRetryRouteRemoval = errors.New("waiting to retry route removal")

func (r tunRuntime) domainRouteHandler(ctx context.Context, name string, p systemtun.Plan, added learnedRoutes) func(netip.Addr) error {
	var lastNotice string
	var lastSent time.Time
	return func(ip netip.Addr) error {
		if systemtun.IsReserved(ip) {
			return nil
		}
		// A previously yielded address may not become a new DNS grant.
		if contains(p.PeerBypass, ip) {
			diag.Printf(ctx, "tun.route.dynamic result=failed reason=session_conflict ip=%s", ip)
			for _, peer := range r.peers {
				if contains(peer.routes, ip) {
					return peerRouteError(ip, peer.name)
				}
			}
			return fmt.Errorf("%s 正由其他 UnEasyConnect 配置使用，暂时无法通过当前 VPN 访问该地址。", ip)
		}
		if r.skipped[ip] {
			diag.Printf(ctx, "tun.route.dynamic result=failed reason=other_tunnel ip=%s", ip)
			return fmt.Errorf("%s 正由其他 VPN 或网络工具使用，暂时无法通过当前 VPN 访问该地址。", ip)
		}
		// Bypass rules already keep the address off the TUN, even if the
		// gateway or SSH first hop also falls within a bypassed subnet.
		for _, b := range p.Bypass {
			if b.Contains(ip) {
				return nil
			}
		}
		if slices.Contains(p.Exclude, ip) {
			diag.Printf(ctx, "tun.route.dynamic result=failed reason=excluded ip=%s", ip)
			return fmt.Errorf("domain resolves to excluded VPN underlay")
		}
		if _, installed := added[ip]; p.Contains(ip) || installed {
			return nil
		}
		if len(added) >= 4096 {
			return errors.New("VPN dynamic route limit exceeded")
		}
		if err := r.addRoute(name, ip); err != nil {
			diag.Printf(ctx, "tun.route.dynamic result=failed ip=%s%s", ip, systemtun.SetupDiagnostic(err))
			// Never wait here for the UI or logs.
			if r.notices != nil && time.Since(lastSent) >= 30*time.Second {
				if message := dynamicRouteNotice(ip, err); message != lastNotice {
					select {
					case r.notices <- message:
						lastNotice, lastSent = message, time.Now()
					default:
					}
				}
			}
			return err
		}
		added[ip] = learnedRoute{}
		diag.Printf(ctx, "tun.route.dynamic result=ok source=dns ip=%s active=%d", ip, len(added))
		return nil
	}
}

func runTUN(ctx context.Context, c vpnClient, t *protocol.Tunnel, p systemtun.Plan, manualHosts map[string][]netip.Addr, out io.Writer, ready func(), owner *session) (err error) {
	resources, _ := c.Resources()
	hosts, domains, e := prepareTUNHosts(p, t.IP, routedGatewayHosts(p, t.IP, resources.Hosts), manualHosts)
	if e != nil {
		return &stopReconnectError{e}
	}
	if ac, ok := c.(*atrust.Client); ok {
		if err := ac.EnableTUN(ctx, t, p, manualHosts); err != nil {
			return &stopReconnectError{err}
		}
		defer t.Close()
	}
	// A dynamic resolver may hand out virtual addresses from a reserved pool.
	// Never surrender any part of that pool or its precompiled routes.
	automatic := !p.Manual
	if mapper, ok := t.PacketConn.(interface{ MappingNames() []string }); ok {
		if names := mapper.MappingNames(); len(names) != 0 {
			domains = append(domains, names...)
			slices.Sort(domains)
			domains = slices.Compact(domains)
			automatic = false
		}
	}
	p.Mappings = domains
	if automatic {
		p.MarkOptional(t.IP, hosts)
	}
	var conflicts systemtun.RouteEvents
	p.Report = conflicts.Record // Do not call a diagnostic sink under the manager lock.
	p, peers, e := owner.reserveTUN(t.IP, p, automatic)
	var affected []netip.Prefix
	for _, event := range conflicts.Events {
		reportRoute(ctx, event)
		affected = append(affected, event.Prefix)
	}
	if e != nil {
		t.DebugRouteRules(ctx, affected)
		return &stopReconnectError{e}
	}
	for _, peer := range peers {
		for _, prefix := range peer.routes {
			affected = append(affected, prefix)
			reportRoute(ctx, systemtun.RouteEvent{Prefix: prefix, Action: "skip", Reason: "session_conflict", Source: "session"})
		}
	}
	t.DebugRouteRules(ctx, affected)
	open := systemtun.Backend(systemtun.OpenLocal)
	if owner != nil && owner.openTUN != nil {
		open = owner.openTUN
	}
	var link systemtun.Link
	return runTUNRuntime(ctx, c, t, p, hosts, out, func() {
		if owner != nil {
			owner.manager.mu.Lock()
			owner.tunReady = true
			owner.reportTunnel(link.InterfaceName())
			owner.manager.mu.Unlock()
		}
		ready()
	}, tunRuntime{
		owner: owner,
		peers: peers,
		open: func(ip netip.Addr, transport systemtun.PacketTunnel, plan systemtun.Plan) (tunRuntimeSession, error) {
			session, err := open(ip, transport, plan)
			if err != nil {
				return tunRuntimeSession{}, err
			}
			link = session
			closeLink := func() error {
				if owner != nil {
					owner.manager.mu.Lock()
					owner.tunReady = false
					owner.manager.mu.Unlock()
				}
				return session.Close()
			}
			return tunRuntimeSession{session.InterfaceName(), closeLink, session.Errors()}, nil
		},
		hosts: func(ctx context.Context, _ vpnClient, t *protocol.Tunnel, _ string, p systemtun.Plan, h map[string][]netip.Addr) (func() error, <-chan error, error) {
			return startTUNHosts(ctx, t, p, h, link.MapDNS)
		},
		addRoute: func(name string, ip netip.Addr) error {
			return owner.addRoute(name, ip, func(_ string, dst netip.Addr) error { return link.AddRoute(dst) })
		},
		removeRoute: func(name string, ip netip.Addr) error {
			return owner.changeRoute(name, ip, false, func(_ string, dst netip.Addr) error { return link.RemoveRoute(dst) })
		},
		keepalive: newKeepaliveTimer(c),
	})
}

func runTUNRuntime(ctx context.Context, c vpnClient, t *protocol.Tunnel, p systemtun.Plan, hosts map[string][]netip.Addr, out io.Writer, ready func(), runtime tunRuntime) (err error) {
	defer runtime.keepalive.stop()
	if t.Policy != nil {
		t.Policy.SetDNS(p.DNS)
	}
	var report systemtun.RouteEvents
	p.Report = report.Record
	session, err := runtime.open(t.IP, t, p)
	p.Report = nil
	var affected []netip.Prefix
	for _, event := range report.Events {
		reportRoute(ctx, event)
		if event.Action != "verify" {
			affected = append(affected, event.Prefix)
		}
	}
	t.DebugRouteRules(ctx, affected)
	if err == nil {
		defer func() { err = joinCleanup(err, session.close()) }()
		err = runtime.applySkips(&p, report)
	}
	diag.Printf(ctx, "tun.open result=%s%s", diag.Result(err), systemtun.SetupDiagnostic(err))
	if err != nil {
		return &stopReconnectError{err}
	}
	if t.Policy != nil && !p.Manual {
		runtime.notices = make(chan string, 1)
		defer runtime.trackRoutes(ctx, session.name, p, t.Policy)()
	}
	closeHosts, hostErrors, err := runtime.hosts(ctx, c, t, session.name, p, hosts)
	diag.Printf(ctx, "tun.hosts count=%d result=%s", len(hosts), diag.Result(err))
	if err != nil {
		return &stopReconnectError{err}
	}
	defer func() { err = joinCleanup(err, closeHosts()) }()
	if ac := runtime.keepalive.spa; ac != nil {
		if err := ac.StartOnline(ctx); err != nil {
			return err
		}
		runtime.keepalive.spaTicks = ac.SPATicks()
	}
	fmt.Fprintf(out, "VPN ready; system interface %s; %d routes; applications need no proxy\n", session.name, len(p.Routes))
	if len(p.Guarded) != 0 {
		diag.Printf(ctx, "tun.guarded targets=%d result=ok", len(p.Guarded))
		fmt.Fprintln(out, restrictedNotice)
	} else {
		for _, r := range p.Routes {
			fmt.Fprintln(out, "VPN route:", r)
		}
	}
	initialNotice := routeNotice(runtime.peers, report.Events)
	if initialNotice != "" {
		fmt.Fprintln(out, initialNotice)
		RouteNotice(ctx, initialNotice)
	}
	ready()
	return waitOnline(ctx, out, &runtime.keepalive, onlineEvents{
		hosts: hostErrors, link: session.errors, session: t.SessionErrors(), notices: runtime.notices, initialNotice: initialNotice,
	})
}

// Own the learned set per link, independent of the protocol's callback
// scheduling. Never hold the manager or packet policy lock during OS work.
// Stop the sweeper and detach callbacks before closing the link.
func (r tunRuntime) trackRoutes(ctx context.Context, name string, p systemtun.Plan, policy protocol.RoutePolicy) func() {
	ctx, cancel := context.WithCancel(ctx)
	var updates sync.Mutex
	added := make(learnedRoutes)
	add := r.domainRouteHandler(ctx, name, p, added)
	policy.SetRouteHandler(func(ip netip.Addr) error {
		updates.Lock()
		defer updates.Unlock()
		if err := ctx.Err(); err != nil {
			return err
		}
		err := add(ip)
		var rollback *systemtun.RouteRollbackError
		if errors.As(err, &rollback) {
			cancel() // Reject even cached grants while the failed link is closing.
		}
		return err
	})
	done := make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-tick.C:
				policy.ExpireRoutes(now, func(ip netip.Addr) error {
					updates.Lock()
					defer updates.Unlock()
					route, ok := added[ip]
					if !ok || route.retained || r.removeRoute == nil {
						return nil
					}
					if ctx.Err() != nil {
						return ctx.Err()
					}
					if now.Before(route.retry) {
						return errRetryRouteRemoval
					}
					err := r.removeRoute(name, ip)
					switch {
					case errors.Is(err, systemtun.ErrRouteNotOwned):
						// Drop the expired authorization but keep the reservation.
						added[ip] = learnedRoute{retained: true}
						diag.Printf(ctx, "tun.route.expire ip=%s result=retained active=%d", ip, len(added))
						return nil
					case err == nil:
						delete(added, ip)
					default:
						added[ip] = learnedRoute{retry: time.Now().Add(30 * time.Second)}
					}
					diag.Printf(ctx, "tun.route.expire ip=%s result=%s active=%d", ip, diag.Result(err), len(added))
					return err
				})
			}
		}
	}()
	return func() { cancel(); <-done; policy.SetRouteHandler(nil) }
}
