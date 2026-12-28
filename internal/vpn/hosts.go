package vpn

import (
	"context"
	"errors"
	"net/netip"
	"sync"

	"uneasyconnect/internal/protocol"
)

type HostResolver struct {
	hosts  map[string][]netip.Addr
	next   map[string]uint64
	mu     sync.Mutex
	dns    func(context.Context, string) ([]string, error)
	policy protocol.DomainLearner
}

// Later maps override earlier maps, so user mappings override server mappings.
func NewHostResolver(dns func(context.Context, string) ([]string, error), policy protocol.DomainLearner, sources ...map[string][]netip.Addr) (*HostResolver, error) {
	r := &HostResolver{hosts: make(map[string][]netip.Addr), next: make(map[string]uint64), dns: dns, policy: policy}
	for _, source := range sources {
		for name, ips := range source {
			host, err := protocol.NormalizeHost(name)
			if err != nil || len(ips) == 0 {
				return nil, errors.New("invalid static hostname mapping")
			}
			for _, ip := range ips {
				if !protocol.ValidHostIP(ip) {
					return nil, errors.New("invalid static IPv4 address")
				}
			}
			r.hosts[host] = append([]netip.Addr(nil), ips...)
		}
	}
	return r, nil
}

func (r *HostResolver) Lookup(ctx context.Context, name string) (netip.Addr, error) {
	if err := ctx.Err(); err != nil {
		return netip.Addr{}, err
	}
	host, err := protocol.NormalizeHost(name)
	if err != nil {
		return netip.Addr{}, err
	}
	if ips := r.hosts[host]; len(ips) > 0 {
		r.mu.Lock()
		ip := ips[r.next[host]%uint64(len(ips))]
		r.next[host]++
		r.mu.Unlock()
		// Learn only existing domain resource grants; never create unrestricted
		// IP rules. Refresh on use so static mappings survive long sessions.
		if r.policy != nil {
			if err := r.policy.Learn(host, ip, 86400); err != nil {
				return netip.Addr{}, err
			}
		}
		return ip, nil
	}
	// DNS answers are learned by Tunnel.ReadPacket with their actual TTL.
	// Do not grant them the static mapping lifetime.
	if r.dns == nil {
		return netip.Addr{}, errors.New("no DNS resolver configured")
	}
	ips, err := r.dns(ctx, host)
	if err != nil {
		return netip.Addr{}, err
	}
	for _, value := range ips {
		if ip, err := netip.ParseAddr(value); err == nil && ip.Is4() {
			return ip, nil
		}
	}
	return netip.Addr{}, errors.New("no VPN DNS IPv4 address")
}
