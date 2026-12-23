package systemtun

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

type Plan struct {
	Mappings []string       `json:"-"`
	Bypass   []netip.Prefix `json:",omitempty"`
	Routes   []netip.Prefix
	DNS      []netip.Addr
	Domains  []string
	Exclude  []netip.Addr
}

// reservedPrefixes are never routed into the VPN TUN interface. Gateway route
// ranges may span these networks, so they are carved out instead of rejected.
var reservedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/3"),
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
		if !ip.Is4() || ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() {
			return p, errors.New("VPN DNS must be a unicast IPv4 address")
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
	var routes []netip.Prefix
	for _, r := range p.Routes {
		if !r.Addr().Is4() || r.Bits() == 0 {
			return p, errors.New("TUN supports IPv4 split routes only; default routes are not accepted")
		}
		r = r.Masked()
		pieces := []netip.Prefix{r}
		for _, reserved := range reservedPrefixes {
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
			var next []netip.Prefix
			for _, piece := range pieces {
				next = append(next, subtractIP(piece, ip)...)
			}
			pieces = next
		}
		for _, bypass := range p.Bypass {
			var next []netip.Prefix
			for _, piece := range pieces {
				next = append(next, subtractPrefix(piece, bypass.Masked())...)
			}
			pieces = next
		}
		if len(routes)+len(pieces) > 16384 {
			return p, errors.New("VPN route plan exceeds 16384 prefixes")
		}
		routes = append(routes, pieces...)
	}
	sort.Slice(routes, func(i, j int) bool {
		if routes[i].Bits() != routes[j].Bits() {
			return routes[i].Bits() < routes[j].Bits()
		}
		return routes[i].Addr().Less(routes[j].Addr())
	})
	p.Routes = nil
	for _, r := range routes {
		covered := false
		for _, previous := range p.Routes {
			if previous.Contains(r.Addr()) {
				covered = true
				break
			}
		}
		if !covered {
			p.Routes = append(p.Routes, r)
		}
	}
	if len(p.Routes) == 0 {
		return p, errors.New("no VPN routes remain after excluding underlay endpoints")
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
	bits := p.Bits() + 1
	a := p.Addr().As4()
	index := p.Bits() / 8
	a[index] |= byte(1 << (7 - p.Bits()%8))
	left := netip.PrefixFrom(p.Addr(), bits)
	right := netip.PrefixFrom(netip.AddrFrom4(a), bits)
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
