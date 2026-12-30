package client

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"uneasyconnect/internal/atrust"
	"uneasyconnect/internal/protocol"
	"uneasyconnect/internal/socks5"
	"uneasyconnect/internal/systemtun"
)

// DNS suffixes score 2..254. A known target always outranks a DNS
// candidate, even when the target cannot be used (no fallback on denial).
const (
	resourceRank = 256
	hostRank     = 258
)

type unifiedRules struct {
	include, exclude []netip.Prefix
	underlay         []netip.Addr
	manual, gateway  map[string][]netip.Addr
	domainInfo       func(string, uint16) atrust.TCPDomainInfo
	domains          []string
	dns              bool
}

func newUnifiedRules(cfg *Config, resources protocol.Resources) (unifiedRules, error) {
	r := unifiedRules{manual: cfg.Hosts, gateway: resources.Hosts}
	if cfg.Routes == "auto" {
		r.exclude = slices.Clone(resources.Bypass)
	} else if cfg.Routes != "" && cfg.Routes != "0.0.0.0/0" {
		var err error
		r.include, err = systemtun.ParsePrefixes(cfg.Routes)
		if err != nil {
			return r, err
		}
	}
	if cfg.Exclude != "" {
		for _, v := range strings.Split(cfg.Exclude, ",") {
			p, err := parseExclusion(v)
			if err != nil {
				return r, err
			}
			r.exclude = append(r.exclude, p)
		}
	}
	if cfg.DNSDomains != "" {
		for _, v := range strings.Split(cfg.DNSDomains, ",") {
			r.domains = append(r.domains, strings.TrimSuffix(strings.ToLower(v), "."))
		}
	}
	return r, nil
}

func (r unifiedRules) excluded(ip netip.Addr) bool {
	return !protocol.ValidHostIP(ip) || systemtun.IsReserved(ip) || slices.Contains(r.underlay, ip) || contains(r.exclude, ip)
}

func (r unifiedRules) permits(ip netip.Addr) bool {
	return !r.excluded(ip) && (len(r.include) == 0 || contains(r.include, ip))
}

func (r unifiedRules) dnsRank(host string) int {
	if !r.dns {
		return 0
	}
	if len(r.domains) == 0 {
		return 1
	}
	best := 0
	for _, d := range r.domains {
		if host == d || strings.HasSuffix(host, "."+d) {
			best = max(best, len(d)+1)
		}
	}
	return best
}

type tcpGrant func(string, uint16) bool

// Scoring runs under the hub lock, including for offline snapshots. It
// must not retain the tunnel, perform I/O or advance a service's rotation.
func (r unifiedRules) rank(match tcpGrant) unifiedRank {
	return func(host string, port uint16) int {
		if ip, err := netip.ParseAddr(host); err == nil {
			if r.permits(ip) && match(host, port) {
				return resourceRank
			}
			return 0
		}
		if ips := r.manual[host]; len(ips) != 0 {
			if r.permits(ips[0]) && match(ips[0].String(), port) {
				return hostRank
			}
			// Keep an unusable explicit mapping ahead of DNS fallback.
			return hostRank - 1
		}
		if match(host, port) || len(r.gateway[host]) != 0 {
			return resourceRank
		}
		if r.domainInfo != nil {
			if r.domainInfo(host, port).Known {
				return 0
			}
		}
		return r.dnsRank(host)
	}
}

type unifiedNetwork interface {
	socks5.ContextDialer
	LookupIPv4(context.Context, string) ([]string, error)
	DialPinned(context.Context, string, netip.Addr) (net.Conn, error)
}

type unifiedDialer struct {
	unifiedRules
	network unifiedNetwork
	match   tcpGrant
}

func (d unifiedDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := unifiedTarget(address)
	if err != nil || network != "tcp" {
		return nil, socks5.ErrDenied
	}
	grant := d.match(host, port)
	if ip, err := netip.ParseAddr(host); err == nil {
		if !grant || !d.permits(ip) {
			return nil, socks5.ErrDenied
		}
		return d.network.DialContext(ctx, network, address)
	}
	ips := d.manual[host]
	var info atrust.TCPDomainInfo
	if d.domainInfo != nil {
		info = d.domainInfo(host, port)
		if info.Known && !grant {
			return nil, socks5.ErrDenied
		}
		if len(ips) == 0 {
			ips = info.Mapping
		}
	}
	if len(ips) == 0 {
		ips = d.gateway[host]
	}
	// Preserve node-resolved domains and native service address rotation
	// whenever no local address checks or DNS restrictions are necessary.
	native := grant && len(d.manual[host]) == 0 && len(d.include) == 0 && len(d.exclude) == 0
	if native && (info.NodeResolved || len(d.underlay) == 0 && (len(ips) > 0 || !d.dns || d.dnsRank(host) > 0)) {
		return d.network.DialContext(ctx, network, address)
	}
	if len(ips) == 0 {
		if d.dnsRank(host) == 0 {
			return nil, socks5.ErrDenied
		}
		answers, err := d.network.LookupIPv4(ctx, host)
		if err != nil {
			return nil, err
		}
		for _, answer := range answers {
			if ip, err := netip.ParseAddr(answer); err == nil && ip.Is4() {
				ips = append(ips, ip)
			}
		}
	}
	for _, ip := range ips {
		if !d.permits(ip) {
			continue
		}
		if grant && len(d.manual[host]) == 0 {
			return d.network.DialPinned(ctx, address, ip)
		}
		if d.match(ip.String(), port) {
			if grant && d.domainInfo != nil {
				// Keep aTrust's service exclusions in force for manual hosts.
				return d.network.DialPinned(ctx, address, ip)
			}
			return d.network.DialContext(ctx, network, net.JoinHostPort(ip.String(), strconv.Itoa(int(port))))
		}
	}
	return nil, socks5.ErrDenied
}

// tcpRouting constructs the same matcher, denial checks and pinned dialer
// for a proxy CONNECT and a TCP flow accepted by the shared TUN.
func tcpRouting(c vpnClient, t *protocol.Tunnel, n unifiedNetwork, r unifiedRules, tunMatch tcpGrant) (unifiedDialer, tcpGrant, unifiedRank, error) {
	var match, scope tcpGrant
	if ac, ok := c.(*atrust.Client); ok {
		match, scope = ac.TCPMatcher(), ac.TCPConflictMatcher()
		r.domainInfo = ac.TCPDomainInfo()
	} else if t.Policy != nil {
		match = t.Policy.TCPMatcher()
		scope = match
	} else if tunMatch == nil {
		return unifiedDialer{}, nil, nil, errors.New("SOCKS5共享端口缺少 VPN 服务器授权策略")
	}
	if tunMatch != nil {
		hasPolicy := t.Policy != nil
		wrap := func(base tcpGrant) tcpGrant {
			return func(host string, port uint16) bool {
				if _, err := netip.ParseAddr(host); err == nil {
					return tunMatch(host, port) && (base == nil || hasPolicy || base(host, port))
				}
				return base != nil && base(host, port)
			}
		}
		match, scope = wrap(match), wrap(scope)
	}
	rank, advertised := r.rank(match), r.rank(scope)
	allowed := func(host string, port uint16) bool {
		score := rank(host, port)
		return score > 0 && (score >= resourceRank || advertised(host, port) < resourceRank)
	}
	return unifiedDialer{r, n, match}, allowed, advertised, nil
}
