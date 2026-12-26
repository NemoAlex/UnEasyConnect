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
	"uneasyconnect/internal/easyconnect"
)

type streamCore interface {
	DomainResources() (refclient.DomainResources, error)
	Excluded(app, host string, ip netip.Addr, protocol string, port int) bool
	HasL3TCP(net.IP, int) bool
	DialTCP(context.Context, *net.TCPAddr) (net.Conn, error)
}

func newStreamDial(core streamCore) easyconnect.StreamDialFunc {
	var tcp, l3, miss, dns sync.Once
	return func(ctx context.Context, host string, port int, mapped bool, lookup func() (netip.Addr, error)) (net.Conn, error) {
		var domain refclient.DomainResource
		if _, err := netip.ParseAddr(host); err != nil {
			host, err = easyconnect.NormalizeHost(host)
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
				return nil, easyconnect.ErrStreamUnhandled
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
			return nil, easyconnect.ErrStreamUnhandled
		}
		miss.Do(func() { diagnostic.Printf(ctx, "atrust.stream result=no_resource") })
		return nil, refclient.ErrResourceNotFound
	}
}

// TCPMatcher returns only resource metadata, without retaining the session.
func (c *Client) TCPMatcher() func(string, uint16) bool { return c.core.TCPMatcher() }
