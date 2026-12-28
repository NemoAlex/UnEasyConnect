package atrust

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"

	refclient "uneasyconnect/internal/atrustref/client"
	"uneasyconnect/internal/atrustref/resolve"
	"uneasyconnect/internal/diagnostic"
	"uneasyconnect/internal/protocol"
)

type streamCore interface {
	DomainResources() (refclient.DomainResources, error)
	Excluded(app, host string, ip netip.Addr, protocol string, port int) bool
	HasL3TCP(net.IP, int) bool
	DialTCP(context.Context, *net.TCPAddr) (net.Conn, error)
}

func newStreamDial(core streamCore) protocol.StreamDialFunc {
	var tcp, l3, miss, dns sync.Once
	return func(ctx context.Context, host string, port int, mapped bool, lookup func() (netip.Addr, error)) (net.Conn, error) {
		var domain refclient.DomainResource
		if _, err := netip.ParseAddr(host); err != nil {
			host, err = protocol.NormalizeHost(host)
			if err != nil {
				return nil, err
			}
			rules, err := core.DomainResources()
			if err != nil {
				return nil, err
			}
			var known bool
			domain, known = rules.Select(host, "tcp", port)
			if known && (domain.AppID == "" || core.Excluded(domain.AppID, host, netip.Addr{}, "tcp", port)) {
				miss.Do(func() { diagnostic.Printf(ctx, "atrust.stream result=no_resource") })
				return nil, refclient.ErrResourceNotFound
			}
			if domain.EnableTCPPrefL3 {
				// ProxyTarget resolves and binds this name to a private stack
				// destination. Never require an unrelated IP grant for it.
				l3.Do(func() { diagnostic.Printf(ctx, "atrust.stream channel=l3") })
				return nil, protocol.ErrStreamUnhandled
			}
			if mapped || domain.Mapping != nil {
				domain.AddrPretend = false
			}
			ctx = context.WithValue(ctx, resolve.ContextKeyResolveHost, host)
		}
		addr := &net.TCPAddr{IP: net.IPv4zero, Port: port}
		// Only a node-resolved TCP domain can be dialed without an IPv4 address.
		if !mapped && domain.Mapping != nil {
			addr.IP = domain.Mapping.Next().AsSlice()
		} else if domain.AppID == "" || !domain.AddrPretend {
			ip, err := lookup()
			if err != nil {
				dns.Do(func() { diagnostic.Printf(ctx, "atrust.stream result=resolve_failed") })
				return nil, err
			}
			addr.IP = net.IP(ip.AsSlice())
		}
		if domain.AppID != "" {
			ctx = context.WithValue(ctx, resolve.ContextKeyDomainResource, domain)
		}
		conn, err := core.DialTCP(ctx, addr)
		if err == nil {
			tcp.Do(func() { diagnostic.Printf(ctx, "atrust.stream channel=tcp") })
			return conn, nil
		}
		if errors.Is(err, refclient.ErrResourceExcluded) || !errors.Is(err, refclient.ErrResourceNotFound) {
			return nil, err
		}
		if domain.AppID == "" && core.HasL3TCP(addr.IP, port) {
			l3.Do(func() { diagnostic.Printf(ctx, "atrust.stream channel=l3") })
			return nil, protocol.ErrStreamUnhandled
		}
		miss.Do(func() { diagnostic.Printf(ctx, "atrust.stream result=no_resource") })
		return nil, refclient.ErrResourceNotFound
	}
}

// Keep the existing tunnel and manual host rules authoritative. An SPA
// proxy alone never grants access to a host, port or ordinary L3 resource.
func (c *Client) streamDial() protocol.StreamDialFunc {
	tunnel := newStreamDial(c.core)
	web, d := c.spaWeb, c.d
	if web == nil || !d.verifiedGateway() {
		return tunnel
	}
	known := c.core.TCPResourceKnown()
	return func(ctx context.Context, host string, port int, mapped bool, lookup func() (netip.Addr, error)) (net.Conn, error) {
		if !mapped && port > 0 && port <= 65535 {
			if r, key, ok := web.match(host, uint16(port)); ok && !known(key.host, key.port) {
				return web.dial(ctx, d, r, key)
			}
		}
		return tunnel(ctx, host, port, mapped, lookup)
	}
}

// TCPMatcher returns only resource metadata, without retaining the session.
func (c *Client) TCPMatcher() func(string, uint16) bool {
	tunnel, web := c.core.TCPMatcher(), c.spaWeb
	if web == nil {
		return tunnel
	}
	known := c.core.TCPResourceKnown()
	return func(host string, port uint16) bool {
		if tunnel(host, port) {
			return true
		}
		_, key, ok := web.match(host, port)
		return ok && !known(key.host, key.port)
	}
}

// TCPConflictMatcher tracks explicit policy updates, including withdrawals.
// It must never be used to authorize a dial. Session shutdown clears live
// authorization but is not a policy withdrawal.
func (c *Client) TCPConflictMatcher() func(string, uint16) bool {
	tunnel := c.core.TCPMatcher()
	if c.spaWeb == nil {
		return tunnel
	}
	advertised, known := &c.spaWeb.advertised, c.core.TCPResourceKnown()
	return func(host string, port uint16) bool {
		if tunnel(host, port) {
			return true
		}
		scope := advertised.Load()
		if scope == nil {
			return false
		}
		key := webEndpoint{webHost(host), port}
		_, ok := (*scope)[key]
		return ok && !known(key.host, port)
	}
}

// TCPDomainInfo exposes only service-specific metadata for unified routing.
// An explicitly denied port must never fall through to an IP-only grant.
type TCPDomainInfo struct {
	Known, NodeResolved bool
	Mapping             []netip.Addr
}

func (c *Client) TCPDomainInfo() func(string, uint16) TCPDomainInfo {
	rules, _ := c.core.DomainResources()
	return func(host string, port uint16) TCPDomainInfo {
		rule, known := rules.Select(host, "tcp", int(port))
		info := TCPDomainInfo{Known: known, NodeResolved: rule.AddrPretend && !rule.EnableTCPPrefL3}
		if rule.Mapping != nil {
			info.Mapping = rule.Mapping.IPs
		}
		return info
	}
}
