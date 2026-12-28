package atrust

import (
	"context"
	"encoding/binary"
	"errors"
	"hash/fnv"
	"net/netip"
	"slices"
	"strings"

	"inet.af/netaddr"

	refclient "uneasyconnect/internal/atrustref/client"
	ref "uneasyconnect/internal/atrustref/client/atrust"
	"uneasyconnect/internal/mappingdns"
	"uneasyconnect/internal/protocol"
	"uneasyconnect/internal/systemtun"
)

// A plain DNS answer cannot represent different backends for the same name.
func splitMappings(grants []refclient.DomainResource) bool {
	for i := 1; i < len(grants); i++ {
		first, next := grants[0].Mapping, grants[i].Mapping
		if first != next && (first == nil || next == nil || !slices.Equal(first.IPs, next.IPs)) {
			return true
		}
	}
	return false
}

// Split mappings require local aliases even with upstream VPN DNS disabled.
func tunDomainNames(rules refclient.DomainResources, dnsEnabled bool) ([]string, bool) {
	var names []string
	wildcard := false
	for key, grants := range rules {
		if !dnsEnabled && !splitMappings(grants) {
			continue
		}
		name := strings.TrimPrefix(key, ".")
		if normalized, e := protocol.NormalizeHost(name); e != nil || normalized != name || len(grants) == 0 {
			continue
		}
		if strings.HasPrefix(key, ".") {
			wildcard = true
		}
		names = append(names, key)
	}
	slices.Sort(names)
	return names, wildcard
}

// PlanTUN reserves a small, session-local slice of the benchmarking range
// before Normalize, including for a gateway that only publishes names.
func (c *Client) PlanTUN(p *systemtun.Plan, dnsEnabled bool) error {
	c.tunOptions = ref.TUNOptions{}
	if c.core == nil {
		return errors.New("aTrust tunnel not initialized")
	}
	rules, err := c.core.DomainResources()
	if err != nil {
		return err
	}
	names, wildcard := tunDomainNames(rules, dnsEnabled)
	c.tunOptions.Names = names
	if len(c.tunOptions.Names) == 0 {
		return nil
	}
	self, err := c.core.IP()
	if err != nil {
		return err
	}
	hash := fnv.New32a()
	hash.Write([]byte(c.host))
	hash.Write(self)
	avoid := slices.Concat(p.Exclude, p.DNS)
	if addr, ok := netip.AddrFromSlice(self); ok {
		avoid = append(avoid, addr.Unmap())
	}
	for _, ep := range c.core.NodeTargets() {
		if ap, e := netip.ParseAddrPort(ep); e == nil {
			avoid = append(avoid, ap.Addr().Unmap())
		}
	}
	resources, err := c.core.IPResources()
	if err != nil {
		return err
	}
	pool := domainPool(*p, resources, avoid, hash.Sum32(), len(c.tunOptions.Names), wildcard)
	if !pool.IsValid() {
		// With no alias range, keep ambiguous names on the local resolver
		// so that it refuses them instead of rotating across services.
		c.tunOptions.Names, _ = tunDomainNames(rules, false)
		// A manual plan never implicitly expands to capture domain traffic.
		if p.Manual || len(p.Routes) > 0 {
			return nil
		}
		return errors.New("aTrust has no available TUN domain address range")
	}
	c.tunOptions.Pool = pool
	if !p.Manual {
		p.Routes = append(p.Routes, pool)
	}
	return nil
}

func domainPool(p systemtun.Plan, resources []refclient.IPResource, avoid []netip.Addr, seed uint32, count int, wildcard bool) netip.Prefix {
	// The routing set is merged and has node addresses subtracted, so a
	// default grant can look like many specific routes. Check the original
	// grants for real services that must not be shadowed in any routing mode.
	area := netaddr.MustParseIPPrefix("198.18.0.0/15").Range()
	base := area.From().As4()
	global := netaddr.MustParseIPPrefix("0.0.0.0/0").Range()
	var occupied []netaddr.IPRange
	for _, r := range resources {
		start, ok1 := netaddr.FromStdIP(r.IPMin)
		end, ok2 := netaddr.FromStdIP(r.IPMax)
		if !ok1 || !ok2 {
			continue
		}
		span := netaddr.IPRangeFrom(start, end)
		if span != global && span.Overlaps(area) {
			occupied = append(occupied, span)
		}
	}
	bits := 24
	if wildcard {
		bits = 20
	}
	for bits > 15 && (1<<(32-bits))-2 < count {
		bits--
	}
	for ; bits <= 24; bits++ {
		if (1<<(32-bits))-2 < count {
			break
		}
		n := uint32(1) << (bits - 15)
		for i := uint32(0); i < n; i++ {
			var raw [4]byte
			binary.BigEndian.PutUint32(raw[:], binary.BigEndian.Uint32(base[:])+(((seed+i)%n)<<(32-bits)))
			pool := netip.PrefixFrom(netip.AddrFrom4(raw), bits)
			if slices.ContainsFunc(avoid, pool.Contains) || slices.ContainsFunc(p.Bypass, pool.Overlaps) {
				continue
			}
			candidate := netaddr.IPPrefixFrom(netaddr.IPFrom4(raw), uint8(bits)).Range()
			if slices.ContainsFunc(occupied, candidate.Overlaps) {
				continue
			}
			if p.Manual && !slices.ContainsFunc(p.Routes, func(r netip.Prefix) bool { return r.Bits() <= bits && r.Contains(pool.Addr()) }) {
				continue
			}
			return pool
		}
	}
	return netip.Prefix{}
}

func (c *Client) EnableTUN(ctx context.Context, t *protocol.Tunnel, p systemtun.Plan, manualHosts map[string][]netip.Addr) error {
	o := c.tunOptions
	if !o.Pool.IsValid() {
		// Manual overrides have a single address list for every service.
		o.Names = slices.DeleteFunc(slices.Clone(o.Names), func(name string) bool { return len(manualHosts[name]) > 0 })
	} else {
		// Recheck the final exclusions, including actual endpoints discovered
		// by dialers after the initial resource plan.
		if !slices.ContainsFunc(p.Routes, func(r netip.Prefix) bool { return r.Bits() <= o.Pool.Bits() && r.Contains(o.Pool.Addr()) }) {
			return errors.New("aTrust domain address pool conflicts with a VPN endpoint")
		}
		o.Hosts = manualHosts
		o.Routed = p.Contains
		for host, ips := range manualHosts {
			if slices.ContainsFunc(ips, o.Pool.Contains) {
				return errors.New("aTrust host mapping conflicts with the virtual domain address pool")
			}
			if _, found := slices.BinarySearch(c.tunOptions.Names, host); found {
				continue
			}
			for i, candidate := range host {
				if candidate != '.' {
					continue
				}
				if _, found := slices.BinarySearch(c.tunOptions.Names, host[i:]); found {
					o.Names = append(o.Names, host)
					break
				}
			}
		}
		pool := o.Pool
		o.AllowIP = func(ip netip.Addr) bool {
			return protocol.ValidHostIP(ip) && !systemtun.IsReserved(ip) && ip != t.IP && !pool.Contains(ip) &&
				!slices.Contains(p.Exclude, ip) && !slices.ContainsFunc(p.Bypass, func(r netip.Prefix) bool { return r.Contains(ip) }) &&
				(!p.Manual || p.Contains(ip))
		}
		o.Resolve = func(ctx context.Context, name string) (netip.Addr, error) {
			return mappingdns.LookupIPv4(ctx, p.DNS, name)
		}
	}
	conn, err := c.core.NewTUNConn(ctx, t.PacketConn, o)
	if err != nil {
		return err
	}
	t.PacketConn = conn
	if c.d != nil && c.d.SPAEnabled() {
		c.d.spaMu.Lock()
		c.d.spaRouted = p.Contains
		c.d.spaMu.Unlock()
	}
	return nil
}

// SharedTUNNames returns the domain grants whose original name must survive
// system DNS. The shared ingress supplies aliases and the proxy stack handles
// actual aTrust service selection.
func (c *Client) SharedTUNNames(p systemtun.Plan) ([]string, netip.Prefix) {
	if c.d != nil && c.d.SPAEnabled() {
		c.d.spaMu.Lock()
		c.d.spaRouted = p.Contains
		c.d.spaMu.Unlock()
	}
	return slices.Clone(c.tunOptions.Names), c.tunOptions.Pool
}

func (c *Client) PacketMatcher() func(string, string, uint16) (bool, bool, func() netip.Addr) {
	return c.core.PacketMatcher()
}
