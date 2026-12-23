package atrust

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"strconv"
	"strings"

	refclient "uneasyconnect/internal/atrustref/client"
	"uneasyconnect/internal/atrustref/resolve"
	"uneasyconnect/internal/easyconnect"
)

// streamCore is the aTrust TCP tunnel and resource table used by SOCKS.
// L3-preferred TCP is still sent on the TCP tunnel: SOCKS has a hostname,
// not the pretend address an L3 packet would need.
type streamCore interface {
	DomainResources() (refclient.DomainResources, error)
	IPResources() ([]refclient.IPResource, error)
	DialTCP(context.Context, *net.TCPAddr) (net.Conn, error)
}

func (c *Client) dialStream(ctx context.Context, network, address string) (net.Conn, error) {
	if c.core == nil {
		return nil, easyconnect.ErrStreamUnhandled
	}
	return dialATrustStream(c.core, ctx, network, address)
}

func dialATrustStream(core streamCore, ctx context.Context, network, address string) (net.Conn, error) {
	if network != "tcp" && network != "tcp4" {
		return nil, easyconnect.ErrStreamUnhandled
	}
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return nil, errors.New("invalid TCP port")
	}
	if ip := net.ParseIP(host); ip != nil {
		return dialATrustIP(core, ctx, ip, port)
	}
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	resources, err := core.DomainResources()
	if err == nil {
		if resource, ok := refclient.MatchDomainResource(domainRules(resources, host), "tcp", port); ok {
			return dialDomainResource(core, ctx, host, port, resource)
		}
	}
	// An IP resource is invisible to a hostname. System DNS is only used to
	// find that address; dialATrustIP still rejects destinations that are not
	// resources. Names that do not resolve stay on the VPN resolver.
	ip, err := resolveStreamIPv4(ctx, host)
	if err != nil {
		return nil, easyconnect.ErrStreamUnhandled
	}
	return dialATrustIP(core, ctx, ip, port)
}

func dialDomainResource(core streamCore, ctx context.Context, host string, port int, resource refclient.DomainResource) (net.Conn, error) {
	dialCtx := context.WithValue(ctx, resolve.ContextKeyDomainResource, resource)
	dialCtx = context.WithValue(dialCtx, resolve.ContextKeyResolveHost, host)
	if resource.EnableTCPPrefL3 {
		dialCtx = resolve.WithIgnoreTCPPrefL3(dialCtx)
	}
	ip := net.IPv4zero
	if !resource.AddrPretend {
		resolved, err := resolveIPv4(ctx, host)
		if err != nil {
			return nil, err
		}
		ip = resolved
	}
	return core.DialTCP(dialCtx, &net.TCPAddr{IP: ip, Port: port})
}

func dialATrustIP(core streamCore, ctx context.Context, ip net.IP, port int) (net.Conn, error) {
	conn, err := core.DialTCP(ctx, &net.TCPAddr{IP: ip, Port: port})
	if err == nil || !errors.Is(err, refclient.ErrResourceNotFound) {
		return conn, err
	}
	resources, resErr := core.IPResources()
	if resErr != nil {
		return nil, err
	}
	if l3TCPResource(resources, ip, port) {
		return nil, easyconnect.ErrStreamUnhandled
	}
	return nil, err
}

func domainRules(resources refclient.DomainResources, host string) []refclient.DomainResource {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" {
		return nil
	}
	var exact []refclient.DomainResource
	for key, rules := range resources {
		if strings.EqualFold(key, host) {
			exact = append(exact, rules...)
		}
	}
	if len(exact) > 0 {
		return exact
	}
	rest := host
	for {
		dot := strings.IndexByte(rest, '.')
		if dot <= 0 || dot == len(rest)-1 {
			return nil
		}
		rest = rest[dot:]
		for key, rules := range resources {
			if strings.EqualFold(key, rest) {
				return rules
			}
		}
		rest = rest[1:]
	}
}

func l3TCPResource(resources []refclient.IPResource, ip net.IP, port int) bool {
	dst, ok := ipv4Key(ip)
	if !ok {
		return false
	}
	for _, resource := range resources {
		if resource.Protocol != "tcp" && resource.Protocol != "all" {
			continue
		}
		if !resource.EnableTCPPrefL3 || port < resource.PortMin || port > resource.PortMax {
			continue
		}
		start, startOK := ipv4Key(resource.IPMin)
		end, endOK := ipv4Key(resource.IPMax)
		if startOK && endOK && start <= dst && dst <= end {
			return true
		}
	}
	return false
}

func ipv4Key(ip net.IP) (uint32, bool) {
	v4 := ip.To4()
	if v4 == nil {
		return 0, false
	}
	return binary.BigEndian.Uint32(v4), true
}

var resolveStreamIPv4 = resolveIPv4

func resolveIPv4(ctx context.Context, host string) (net.IP, error) {
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, errors.New("no IPv4 address for " + host)
	}
	return ips[0], nil
}
