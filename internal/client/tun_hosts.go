package client

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sort"

	"uneasyconnect/internal/mappingdns"
	"uneasyconnect/internal/protocol"
	"uneasyconnect/internal/systemtun"
)

// Only gateway mappings are optional. Explicit user mappings are validated below.
func routedGatewayHosts(p systemtun.Plan, self netip.Addr, source map[string][]netip.Addr) map[string][]netip.Addr {
	result := make(map[string][]netip.Addr)
	for name, ips := range source {
		for _, ip := range ips {
			if ip != self && p.Contains(ip) {
				result[name] = append(result[name], ip)
			}
		}
	}
	return result
}

func prepareTUNHosts(p systemtun.Plan, self netip.Addr, sources ...map[string][]netip.Addr) (map[string][]netip.Addr, []string, error) {
	hosts := make(map[string][]netip.Addr)
	for _, source := range sources {
		for name, ips := range source {
			host, err := protocol.NormalizeHost(name)
			if err != nil {
				return nil, nil, err
			}
			hosts[host] = append([]netip.Addr(nil), ips...)
		}
	}
	domains := make([]string, 0, len(hosts))
	for host, ips := range hosts {
		for _, ip := range ips {
			allowed := p.Contains(ip)
			if !protocol.ValidHostIP(ip) || ip == self {
				allowed = false
			}
			for _, excluded := range p.Exclude {
				if ip == excluded {
					allowed = false
				}
			}
			for _, bypass := range p.Bypass {
				if bypass.Contains(ip) {
					allowed = false
				}
			}
			if !allowed {
				return nil, nil, fmt.Errorf("域名 %s 指向的地址 %s 无法通过当前 VPN 访问。请检查域名映射和分流规则。", host, ip)
			}
		}
		domains = append(domains, host)
	}
	sort.Strings(domains)
	return hosts, domains, nil
}

func startMappingDNS(ctx context.Context, hosts map[string][]netip.Addr, upstream []netip.Addr, policy protocol.DomainLearner, install func(netip.AddrPort, []string) (func() error, error), dynamic ...mappingdns.Dynamic) (func() error, <-chan error, error) {
	domains := make([]string, 0, len(hosts))
	for host := range hosts {
		domains = append(domains, host)
	}
	for _, d := range dynamic {
		domains = append(domains, d.MappingNames()...)
	}
	sort.Strings(domains)
	server, err := mappingdns.StartTUN(ctx, hosts, upstream, policy, dynamic...)
	if err != nil {
		return nil, nil, err
	}
	closeDNS, err := install(server.Address(), domains)
	if err != nil {
		server.Close()
		return nil, nil, err
	}
	return func() error { return errors.Join(closeDNS(), server.Close()) }, server.Errors(), nil
}
