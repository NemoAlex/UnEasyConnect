package client

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
)

var ErrResourceNotFound = errors.New("resource not found")
var ErrResourceExcluded = fmt.Errorf("excluded by application: %w", ErrResourceNotFound)

type DialContextFunc func(context.Context, string, string) (net.Conn, error)

// UnderlayDialer provides network connections used to reach the VPN server.
// Implementations must be safe for concurrent use. The caller owns the
// dialer lifecycle; clients do not close it.
type UnderlayDialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
	ExcludeIP(ip net.IP)
}

type IPResource struct {
	IPMin           net.IP
	IPMax           net.IP
	PortMin         int
	PortMax         int
	Protocol        string
	AppID           string
	NodeGroupID     string
	EnableTCPPrefL3 bool
}

type DomainResource struct {
	PortMin         int
	PortMax         int
	Protocol        string
	AppID           string
	NodeGroupID     string
	EnableTCPPrefL3 bool
	AddrPretend     bool
	Mapping         *DomainMapping
}

// A static address list belongs to a particular grant, not the whole name.
// Copies of the selected rule share the same SOCKS rotation counter.
type DomainMapping struct {
	IPs  []netip.Addr
	next atomic.Uint64
}

func (m *DomainMapping) Next() netip.Addr {
	if len(m.IPs) == 0 {
		return netip.Addr{}
	}
	return m.IPs[(m.next.Add(1)-1)%uint64(len(m.IPs))]
}

type DomainResources map[string][]DomainResource

// Select checks the exact name, then progressively shorter wildcard suffixes.
// Within a name, a TCP short tunnel takes precedence over L3. A known name
// with no grant for this port must not fall through to an unrelated IP rule.
func (rules DomainResources) Select(name, protocol string, port int) (rule DomainResource, known bool) {
	for name != "" {
		grants := rules[name]
		known = known || len(grants) > 0
		if protocol == "tcp" {
			if r, ok := MatchDomainResourceWhere(grants, protocol, port, func(r DomainResource) bool { return r.AppID != "" && !r.EnableTCPPrefL3 }); ok {
				return r, true
			}
		}
		if r, ok := MatchDomainResourceWhere(grants, protocol, port, func(r DomainResource) bool { return r.AppID != "" }); ok {
			return r, true
		}
		i := strings.IndexByte(name[1:], '.')
		if i < 0 {
			break
		}
		name = name[i+1:]
	}
	return DomainResource{}, known
}

func MatchDomainResourceWhere(resources []DomainResource, network string, port int, accept func(DomainResource) bool) (DomainResource, bool) {
	for _, resource := range resources {
		protocolMatches := resource.Protocol == network || resource.Protocol == "all"
		portMatches := network == "icmp" || resource.PortMin <= port && port <= resource.PortMax
		if protocolMatches && portMatches && (accept == nil || accept(resource)) {
			return resource, true
		}
	}
	return DomainResource{}, false
}
