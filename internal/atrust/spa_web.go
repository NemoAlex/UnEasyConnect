package atrust

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	ref "uneasyconnect/internal/atrustref/client/atrust"
	"uneasyconnect/internal/protocol"
	"uneasyconnect/internal/resourceinfo"
)

type webEndpoint struct {
	host string
	port uint16
}

type spaWebApp struct {
	webEndpoint
	private        []netip.Addr
	signed         bool
	group          string
	useLAN, useWAN bool
}

type spaWebLines map[webEndpoint][]netip.Addr

type spaWebRoutes struct {
	ports  map[string]uint16
	apps   spaWebLines
	ranked atomic.Pointer[spaWebLines]
}

// Only immutable routing metadata is shared with the SOCKS matcher. Never
// retain the session, activation code or controller cookies in a matcher.
type spaWebAccess struct {
	current atomic.Pointer[spaWebRoutes]
	// The hub retains only endpoint names and ports across disconnects.
	advertised atomic.Pointer[map[webEndpoint]struct{}]
}

func (a *spaWebAccess) clear() {
	if a != nil {
		a.current.Store(nil)
	}
}

func webHost(host string) string {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap().String()
	}
	h, _ := protocol.NormalizeHost(host)
	return h
}

func webEndpointFor(raw string) (webEndpoint, bool) {
	u := resourceinfo.WebURL(raw)
	if u == nil {
		return webEndpoint{}, false
	}
	host := webHost(u.Hostname())
	port := uint64(443)
	if u.Port() != "" {
		port, _ = strconv.ParseUint(u.Port(), 10, 16)
	} else if u.Scheme == "http" {
		port = 80
	}
	return webEndpoint{host, uint16(port)}, host != "" && port != 0
}

// For private DNS the advertised lines supply IPs, not service ports.
// Parse literals only. A broken private mapping must not leak to public DNS.
func privateIPs(lines []string) []netip.Addr {
	var ips []netip.Addr
	for _, raw := range lines {
		if endpoint, err := netip.ParseAddrPort(ref.SPAProxyAddress(raw)); err == nil {
			ip := endpoint.Addr().Unmap()
			if !slices.Contains(ips, ip) {
				ips = append(ips, ip)
			}
		}
	}
	return ips
}

func (p *spaKnockPlan) setTPApps(resources []spaResource) {
	p.tpApps = nil
	for _, r := range resources {
		if r.model != "WEB" && r.model != "TP-WEB-7" {
			continue
		}
		var lines []string
		if r.enableLan {
			lines = append(lines, r.lan...)
		}
		if r.enableWan {
			lines = append(lines, r.wan...)
		}
		var ips []netip.Addr
		if r.dnsProxy {
			ips = privateIPs(lines)
			if len(ips) == 0 {
				continue
			}
		}
		for _, raw := range slices.Concat([]string{r.domain}, r.subAddress, r.tpWebAlias) {
			if target, ok := webEndpointFor(raw); ok {
				p.tpApps = append(p.tpApps, spaWebApp{webEndpoint: target, private: ips, signed: true})
			}
		}
	}
}

// Preserve node group order from the wire. Map iteration and the sorted
// periodic target list both lose the desktop client's first-port preference.
func (p *spaKnockPlan) setWebApps(body []byte, groups map[string]ref.NodeGroup) {
	var r struct {
		Code *int
		Data struct {
			AppList struct {
				Code *int
				Data struct {
					AppInfo []struct {
						Apps []struct {
							AccessModel, AccessAddress, NodeGroupID string
							WebRelativeDomainList                   []string
							Ext                                     json.RawMessage
						}
					}
					Config struct {
						NodeGroupConf struct{ NodeGroupList []struct{ ID string } }
					}
				}
			}
		}
	}
	if json.Unmarshal(body, &r) != nil || r.Code == nil || *r.Code != 0 {
		return
	}
	apps := r.Data.AppList
	if apps.Code != nil && *apps.Code != 0 {
		return
	}
	if groups != nil {
		p.webGroups = groups
		p.nodeOrder = nil
		for _, g := range apps.Data.Config.NodeGroupConf.NodeGroupList {
			lines := groups[g.ID]
			p.nodeOrder = append(p.nodeOrder, lines.WAN...)
			p.nodeOrder = append(p.nodeOrder, lines.LAN...)
		}
	}
	if apps.Data.AppInfo == nil {
		return
	}
	p.webLoaded = true
	p.webApps = nil
	for _, group := range apps.Data.AppInfo {
		for _, app := range group.Apps {
			if app.AccessModel != "WEB" && app.AccessModel != "TP-WEB-7" {
				continue
			}
			var ext struct {
				DNSProxy struct{ Enable, EnableLan, EnableWan int }
			}
			if len(app.Ext) > 0 && json.Unmarshal(app.Ext, &ext) != nil {
				continue
			}
			dns := ext.DNSProxy
			for _, address := range slices.Concat([]string{app.AccessAddress}, app.WebRelativeDomainList) {
				endpoint, ok := webEndpointFor(address)
				if !ok {
					continue
				}
				rule := spaWebApp{webEndpoint: endpoint}
				if dns.Enable == 1 {
					if app.NodeGroupID == "" {
						continue
					}
					rule.group, rule.useLAN, rule.useWAN = app.NodeGroupID, dns.EnableLan == 1, dns.EnableWan == 1
				}
				p.webApps = append(p.webApps, rule)
			}
		}
	}
}

func (p *spaKnockPlan) webRoutes(d *transport) *spaWebRoutes {
	if !d.verifiedGateway() || !d.SPAEnabled() || len(p.webApps)+len(p.tpApps) == 0 {
		return nil
	}
	r := &spaWebRoutes{ports: make(map[string]uint16), apps: make(map[webEndpoint][]netip.Addr)}
	for _, address := range slices.Concat([]string{d.spaGateway}, p.proxyOrder, p.nodeOrder) {
		host, port, err := net.SplitHostPort(address)
		h := webHost(host)
		n, _ := strconv.ParseUint(port, 10, 16)
		if err == nil && h != "" && n != 0 && r.ports[h] == 0 {
			r.ports[h] = uint16(n)
		}
	}
	for _, list := range [][]spaWebApp{p.webApps, p.tpApps} {
		for _, app := range list {
			if _, ok := r.apps[app.webEndpoint]; ok {
				continue
			}
			if app.group != "" {
				g := p.webGroups[app.group]
				var lines []string
				if app.useLAN {
					lines = append(lines, g.LAN...)
				}
				if app.useWAN {
					lines = append(lines, g.WAN...)
				}
				app.private = privateIPs(lines)
				if len(app.private) == 0 {
					continue
				}
			}
			// A generic portal link does not grant an underlay dial to a
			// third-party site. Require an existing target or explicit policy.
			if len(app.private) == 0 && !app.signed && r.ports[app.host] == 0 {
				continue
			}
			ips := slices.DeleteFunc(slices.Clone(app.private), func(ip netip.Addr) bool { return !d.validSPAIP(ip) })
			if len(app.private) != 0 && len(ips) == 0 {
				continue
			}
			r.apps[app.webEndpoint] = ips
		}
	}
	return r
}

func (r *spaWebRoutes) knockPort(host string, target netip.AddrPort) uint16 {
	if port := r.ports[webHost(host)]; port != 0 {
		return port
	}
	if port := r.ports[target.Addr().Unmap().String()]; port != 0 {
		return port
	}
	return target.Port()
}

type resourceDialer interface {
	DialResourceContext(context.Context, netip.AddrPort, uint16) (net.Conn, error)
}

// Probe only explicit private DNS lines, with the application's service
// port. Never sort the authorization snapshot used by concurrent dials.
func (r *spaWebRoutes) rankPrivate(ctx context.Context, d resourceDialer) {
	set := make(map[netip.AddrPort]bool)
	for app, ips := range r.apps {
		for _, ip := range ips {
			set[netip.AddrPortFrom(ip, app.port)] = true
		}
	}
	if len(set) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	targets := slices.Collect(maps.Keys(set))
	delay := make([]time.Duration, len(targets))
	var workers sync.WaitGroup
	const limit = 8
	for start := range min(limit, len(targets)) {
		workers.Go(func() {
			for i := start; i < len(targets) && ctx.Err() == nil; i += limit {
				addr := targets[i]
				at := time.Now()
				conn, err := d.DialResourceContext(ctx, addr, r.knockPort("", addr))
				if err == nil {
					delay[i] = time.Since(at) + 1
					conn.Close()
				}
			}
		})
	}
	workers.Wait()
	score := make(map[netip.AddrPort]time.Duration, len(targets))
	for i, t := range targets {
		score[t] = delay[i]
	}
	ranked := make(spaWebLines)
	for app, ips := range r.apps {
		if len(ips) < 2 {
			continue
		}
		ips = slices.Clone(ips)
		slices.SortStableFunc(ips, func(a, b netip.Addr) int {
			x, y := score[netip.AddrPortFrom(a, app.port)], score[netip.AddrPortFrom(b, app.port)]
			if x == y {
				return 0
			}
			if y == 0 || x > 0 && x < y {
				return -1
			}
			return 1
		})
		ranked[app] = ips
	}
	if len(ranked) > 0 {
		r.ranked.Store(&ranked)
	}
}

// privateIPs deduplicates each list. A change in line order alone does
// not revoke a match that a caller is already dialing.
func samePrivateIPs(a, b []netip.Addr) bool {
	if len(a) != len(b) {
		return false
	}
	if slices.Equal(a, b) {
		return true
	}
	for _, ip := range a {
		if !slices.Contains(b, ip) {
			return false
		}
	}
	return true
}

func (c *Client) updateSPAWeb(ctx context.Context) {
	if c.spaWeb == nil {
		return
	}
	r := c.spaPlan.webRoutes(c.d)
	if r == nil {
		c.spaWeb.clear()
		c.spaWeb.advertised.Store(nil)
		return
	}
	prior := c.spaWeb.current.Load()
	if prior != nil && maps.Equal(prior.ports, r.ports) && maps.EqualFunc(prior.apps, r.apps, samePrivateIPs) {
		r = prior
	} else {
		// Apply revocations before probing without taking other apps offline.
		scope := make(map[webEndpoint]struct{}, len(r.apps))
		for key := range r.apps {
			scope[key] = struct{}{}
		}
		c.spaWeb.advertised.Store(&scope)
		c.spaWeb.current.Store(r)
	}
	if dialer, ok := c.d.spa.(resourceDialer); ok {
		r.rankPrivate(ctx, dialer)
	}
}

func (a *spaWebAccess) match(host string, port uint16) (*spaWebRoutes, webEndpoint, bool) {
	if a == nil {
		return nil, webEndpoint{}, false
	}
	r := a.current.Load()
	if r == nil {
		return nil, webEndpoint{}, false
	}
	key := webEndpoint{webHost(host), port}
	_, ok := r.apps[key]
	return r, key, ok
}

func (a *spaWebAccess) dial(ctx context.Context, d *transport, r *spaWebRoutes, key webEndpoint) (net.Conn, error) {
	dialer, ok := d.spa.(resourceDialer)
	if !ok {
		return nil, errors.New("SPA 资源拨号不可用")
	}
	ips := r.apps[key]
	if ranked := r.ranked.Load(); ranked != nil && len(ips) > 1 {
		ips = (*ranked)[key]
	}
	host := key.host
	var targets []netip.AddrPort
	if len(ips) > 0 {
		host = "" // getKnockAddr sees a literal IP for private DNS.
		for _, ip := range ips {
			targets = append(targets, netip.AddrPortFrom(ip, key.port))
		}
	} else {
		var err error
		targets, err = d.spaDestinations(ctx, net.JoinHostPort(host, strconv.Itoa(int(key.port))))
		if err != nil {
			return nil, err
		}
	}
	var last error
	for _, dst := range targets {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if a.current.Load() != r {
			return nil, errors.New("SPA 资源策略已更新")
		}
		if !d.validSPAIP(dst.Addr()) {
			continue
		}
		conn, err := dialer.DialResourceContext(ctx, dst, r.knockPort(host, dst))
		if err == nil {
			if a.current.Load() != r {
				conn.Close()
				return nil, errors.New("SPA 资源策略已更新")
			}
			return conn, nil
		}
		last = err
	}
	if last != nil {
		return nil, last
	}
	return nil, errors.New("SPA 资源没有可用线路")
}

// An external browser owns its TCP sockets. In web-only mode, include
// matching application lines in the online round without opening a tunnel
// or resolving arbitrary portal links. The normal round deduplicates them.
func (p *spaKnockPlan) browserKnocks(d *transport) []string {
	r := p.webRoutes(d)
	if r == nil {
		return nil
	}
	var addresses []string
	for app, ips := range r.apps {
		if len(ips) == 0 {
			if port := r.ports[app.host]; port != 0 {
				addresses = append(addresses, net.JoinHostPort(app.host, strconv.Itoa(int(port))))
			}
			continue
		}
		for _, ip := range ips {
			target := netip.AddrPortFrom(ip, app.port)
			addresses = append(addresses, netip.AddrPortFrom(ip, r.knockPort("", target)).String())
		}
	}
	slices.Sort(addresses)
	return slices.Compact(addresses)
}
