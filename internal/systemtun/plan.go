package systemtun

import (
	"cmp"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

type Plan struct {
	Report     func(RouteEvent) `json:"-"`          // Synchronous, only during setup.
	Required   []netip.Addr     `json:",omitempty"` // Static mappings to verify, never a source of new routes.
	PeerBypass []netip.Prefix   `json:"-"`
	Optional   []netip.Addr     `json:",omitempty"` // Ordinary automatic host routes, never a source of new targets.
	Manual     bool             `json:"-"`          // Do not learn extra routes from gateway domains.
	Mappings   []string         `json:"-"`
	Guarded    []netip.Addr     `json:",omitempty"` // Targets requiring a verified TUN route, including across helper IPC.
	Bypass     []netip.Prefix   `json:",omitempty"`
	Routes     []netip.Prefix
	DNS        []netip.Addr
	Domains    []string
	Exclude    []netip.Addr
}

var ErrGuardedRoute = errors.New("无法确认必要的地址能通过当前 VPN 访问。请检查分流规则和 DNS 设置。")

// MarkOptional is only used for automatic IP routes. Never allow
// a static name to be directed to an address claimed by a different tunnel.
func (p *Plan) MarkOptional(self netip.Addr, hosts map[string][]netip.Addr) {
	p.Optional = nil
	p.Required = nil
	if p.Manual {
		return
	}
	required := map[netip.Addr]bool{self: true}
	for _, ips := range hosts {
		for _, ip := range ips {
			if !required[ip.Unmap()] {
				p.Required = append(p.Required, ip.Unmap())
			}
			required[ip.Unmap()] = true
		}
	}
	slices.SortFunc(p.Required, netip.Addr.Compare)
	for _, ips := range [][]netip.Addr{p.DNS, p.Guarded} {
		for _, ip := range ips {
			required[ip] = true
		}
	}
	for _, r := range p.Routes {
		if r.Bits() == 32 && !required[r.Addr()] {
			p.Optional = append(p.Optional, r.Addr())
		}
	}
}

// reservedPrefixes are never routed into the VPN TUN interface. Gateway route
// ranges may span these networks, so they are carved out instead of rejected.
var reservedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/3"),
}

func IsReserved(ip netip.Addr) bool {
	for _, prefix := range reservedPrefixes {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

func (p Plan) Contains(ip netip.Addr) bool {
	for _, r := range p.Routes {
		if r.Contains(ip) {
			return true
		}
	}
	return false
}

func ParsePrefixes(s string) ([]netip.Prefix, error) {
	var result []netip.Prefix
	for _, v := range strings.Split(s, ",") {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		p, err := netip.ParsePrefix(v)
		if err != nil {
			return nil, fmt.Errorf("invalid route %q", v)
		}
		result = append(result, p.Masked())
	}
	return result, nil
}
func Normalize(p Plan) (Plan, error) {

	for _, ip := range p.DNS {
		if !ip.Is4() || IsReserved(ip) {
			return p, errors.New("VPN DNS must be a non-reserved IPv4 address")
		}
		p.Routes = append(p.Routes, netip.PrefixFrom(ip, 32))
	}
	if len(p.Routes) == 0 {
		return p, errors.New("TUN needs at least one VPN IPv4 route or DNS server")
	}
	if len(p.Domains) > 0 && len(p.DNS) == 0 {
		return p, errors.New("-dns-domains requires -dns")
	}
	for i, d := range p.Domains {
		d = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
		if len(d) == 0 || len(d) > 253 {
			return p, errors.New("invalid DNS domain")
		}
		for _, label := range strings.Split(d, ".") {
			if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return p, errors.New("invalid DNS domain")
			}
			for _, c := range label {
				if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
					return p, errors.New("invalid DNS domain")
				}
			}
		}
		p.Domains[i] = d
	}
	for _, b := range p.Bypass {
		if !b.IsValid() || !b.Addr().Is4() {
			return p, errors.New("invalid VPN bypass prefix")
		}
	}
	routes := make([]netip.Prefix, 0, len(p.Routes))
	for _, r := range p.Routes {
		if !r.IsValid() || !r.Addr().Is4() {
			return p, errors.New("TUN supports IPv4 routes only")
		}
		r = r.Masked()
		pieces := []netip.Prefix{r}
		for _, reserved := range reservedPrefixes {
			if !r.Overlaps(reserved) {
				continue
			}
			var next []netip.Prefix
			for _, piece := range pieces {
				next = append(next, subtractPrefix(piece, reserved)...)
			}
			pieces = next
		}
		if len(pieces) == 0 {
			continue
		}
		for _, ip := range p.Exclude {
			if !r.Contains(ip.Unmap()) {
				continue
			}
			var next []netip.Prefix
			for _, piece := range pieces {
				next = append(next, subtractIP(piece, ip)...)
			}
			pieces = next
		}
		for _, bypass := range p.Bypass {
			if !r.Overlaps(bypass) {
				continue
			}
			var next []netip.Prefix
			for _, piece := range pieces {
				next = append(next, subtractPrefix(piece, bypass.Masked())...)
			}
			pieces = next
		}
		if len(routes)+len(pieces) > maxRoutes {
			return p, errors.New("当前 VPN 需要设置的网段过多。请减少分流规则后重试。")
		}
		routes = append(routes, pieces...)
	}
	p.Routes = disjointPrefixes(routes)
	// Preserve installation and diagnostic order.
	slices.SortFunc(p.Routes, func(a, b netip.Prefix) int {
		if d := cmp.Compare(a.Bits(), b.Bits()); d != 0 {
			return d
		}
		return a.Addr().Compare(b.Addr())
	})
	// A broader prefix (including a manual default route) may have absorbed
	// an original host route. Pin only addresses already covered after all
	// exclusions. A guard must never introduce a new destination.
	for _, ip := range p.Guarded {
		reason := ""
		switch {
		case !ip.Is4():
			reason = "missing"
		case slices.Contains(p.DNS, ip):
			reason = "dns_conflict"
		case slices.ContainsFunc(p.Exclude, func(a netip.Addr) bool { return a.Unmap() == ip }) ||
			slices.ContainsFunc(p.Bypass, func(b netip.Prefix) bool { return b.Contains(ip) }):
			reason = "excluded"
		case !p.Contains(ip):
			reason = "missing"
		}
		if reason != "" {
			p.report(RouteEvent{Prefix: netip.PrefixFrom(ip, 32), Action: "failed", Reason: reason, Guarded: true})
			return p, ErrGuardedRoute
		}
		host := netip.PrefixFrom(ip, 32)
		if !slices.Contains(p.Routes, host) {
			if len(p.Routes) >= maxRoutes {
				p.report(RouteEvent{Prefix: host, Action: "failed", Reason: "limit", Guarded: true})
				return p, ErrGuardedRoute
			}
			p.Routes = append(p.Routes, host)
		}
	}
	if len(p.Routes) == 0 {
		return p, errors.New("排除这些地址后，当前 VPN 没有可访问的地址。请检查分流规则。")
	}
	if len(p.Required) > maxRoutes || len(p.Optional) > maxRoutes {
		return p, errors.New("当前 VPN 需要设置的地址过多。请检查分流规则和域名映射。")
	}
	for _, ip := range p.Required {
		if !ip.Is4() || !p.Contains(ip) {
			return p, fmt.Errorf("域名映射中的地址 %s 不在当前 VPN 的访问范围内。请检查分流规则。", ip)
		}
	}
	var dns []netip.Addr
	for _, ip := range p.DNS {
		if p.Contains(ip) {
			dns = append(dns, ip)
		}
	}
	p.DNS = dns
	if len(p.Domains) > 0 && len(dns) == 0 {
		return p, errors.New("分流规则排除了所有可用于解析指定域名的 DNS 服务器。请检查分流规则和 DNS 设置。")
	}
	return p, nil
}
func subtractIP(p netip.Prefix, ip netip.Addr) []netip.Prefix {
	if !p.Contains(ip) {
		return []netip.Prefix{p}
	}
	if p.Bits() == 32 {
		return nil
	}
	left, right := splitPrefix(p)
	return append(subtractIP(left, ip), subtractIP(right, ip)...)
}

// subtractPrefix removes a network without installing competing physical routes.
func subtractPrefix(p, excluded netip.Prefix) []netip.Prefix {
	if !p.Overlaps(excluded) {
		return []netip.Prefix{p}
	}
	if excluded.Bits() <= p.Bits() {
		return nil
	}
	bits := p.Bits() + 1
	a := p.Addr().As4()
	a[p.Bits()/8] |= byte(1 << (7 - p.Bits()%8))
	left := netip.PrefixFrom(p.Addr(), bits)
	right := netip.PrefixFrom(netip.AddrFrom4(a), bits)
	return append(subtractPrefix(left, excluded), subtractPrefix(right, excluded)...)
}

func splitPrefix(p netip.Prefix) (netip.Prefix, netip.Prefix) {
	bits := p.Bits() + 1
	a := p.Addr().As4()
	index := p.Bits() / 8
	a[index] |= byte(1 << (7 - p.Bits()%8))
	left := netip.PrefixFrom(p.Addr(), bits)
	right := netip.PrefixFrom(netip.AddrFrom4(a), bits)
	return left, right
}
