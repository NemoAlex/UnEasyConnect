package atrust

import (
	"errors"
	"net/netip"

	"inet.af/netaddr"

	"uneasyconnect/internal/atrustref/client"
)

// PrepareProxy runs once before the proxy's packet pumps start. These aliases
// belong only to the private network stack and never become system routes.
func (c *L3Conn) PrepareProxy(local netip.Addr, dns []netip.Addr) {
	core := c.l3Tunnel.client
	pool := core.proxyPool(local, dns)
	c.proxy = newTUNDomains(TUNOptions{Pool: pool, AllowIP: func(ip netip.Addr) bool {
		return ip.Is4() && ip != local && ip.IsGlobalUnicast() && !pool.Contains(ip)
	}}, core.domainResources)
}

// Select an unused part of the reserved range outside system TUN routes.
// A catch-all policy may span it, but raw dials into the pool are refused.
func (c *Client) proxyPool(local netip.Addr, dns []netip.Addr) netip.Prefix {
	if len(c.domainResources) == 0 {
		return netip.Prefix{}
	}
	var free netaddr.IPSetBuilder
	free.AddPrefix(netaddr.MustParseIPPrefix("240.0.0.0/4"))
	free.Remove(netaddr.IPFrom4(local.As4()))
	for _, ip := range dns {
		if ip.Unmap().Is4() {
			free.Remove(netaddr.IPFrom4(ip.As4()))
		}
	}
	global := netaddr.MustParseIPPrefix("0.0.0.0/0").Range()
	for _, grant := range c.ipResources {
		start, ok1 := netaddr.FromStdIP(grant.IPMin)
		end, ok2 := netaddr.FromStdIP(grant.IPMax)
		span := netaddr.IPRangeFrom(start, end)
		if ok1 && ok2 && span.IsValid() && span != global {
			free.RemoveRange(span)
		}
	}
	if set, err := free.IPSet(); err == nil {
		for bits := uint8(15); bits <= 24; bits++ {
			if p, _, ok := set.RemoveFreePrefix(bits); ok {
				return netip.PrefixFrom(netip.AddrFrom4(p.IP().As4()), int(bits))
			}
		}
	}
	return netip.Prefix{}
}

// PacketMatcher captures only policy metadata. The mapping is rotated only
// by the selected VPN, never while ranking candidates or offline scopes.
func (c *Client) PacketMatcher() func(string, string, uint16) (bool, bool, func() netip.Addr) {
	policy := &Client{resourceIndex: c.resourceIndex, domainResources: c.domainResources, exclusions: c.exclusions}
	return func(network, host string, port uint16) (known, allowed bool, next func() netip.Addr) {
		n := int(port)
		if ip, err := netip.ParseAddr(host); err == nil {
			rule, ok := matchL3IPResource(policy.resourceIndex, ip.AsSlice(), network, n)
			return true, ok && rule.AppID != "" && !policy.Excluded(rule.AppID, "", ip, network, n), nil
		}
		rule, known := policy.domainResources.Select(host, network, n)
		if rule.Mapping != nil {
			next = rule.Mapping.Next
		}
		return known, rule.AppID != "" && !policy.Excluded(rule.AppID, host, netip.Addr{}, network, n), next
	}
}

// ProxyTarget checks the same application that will own the outbound packet.
// A shared IP never acquires the rights of a hostname that resolves to it.
func (c *L3Conn) ProxyTarget(protocol, host string, port int, mapped bool, lookup func() (netip.Addr, error)) (netip.Addr, error) {
	core := c.l3Tunnel.client
	if _, err := netip.ParseAddr(host); err == nil {
		host = ""
	}
	rule, known := c.proxy.rules.Select(host, protocol, port)
	if known && (rule.AppID == "" || protocol == "tcp" && !rule.EnableTCPPrefL3 ||
		core.Excluded(rule.AppID, host, netip.Addr{}, protocol, port)) {
		return netip.Addr{}, client.ErrResourceNotFound
	}
	var ip netip.Addr
	if !mapped && rule.Mapping != nil {
		ip = rule.Mapping.Next()
	} else {
		var err error
		ip, err = lookup()
		if err != nil {
			return netip.Addr{}, err
		}
	}
	if !c.proxy.AllowIP(ip) {
		return netip.Addr{}, client.ErrResourceNotFound
	}
	if !known {
		grant, ok := matchL3IPResource(c.l3Tunnel.resourceIndex, ip.AsSlice(), protocol, port)
		if !ok || grant.AppID == "" || core.Excluded(grant.AppID, host, ip, protocol, port) {
			return netip.Addr{}, client.ErrResourceNotFound
		}
		return ip, nil
	}
	if core.Excluded(rule.AppID, host, ip, protocol, port) {
		return netip.Addr{}, client.ErrResourceExcluded
	}
	if !c.proxy.Pool.IsValid() {
		return netip.Addr{}, errors.New("aTrust has no available proxy domain address range")
	}
	return c.proxy.allocate(tunTarget{name: host, real: ip})
}
