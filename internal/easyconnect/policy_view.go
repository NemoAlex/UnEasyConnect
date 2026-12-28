package easyconnect

import (
	"net/netip"
	"slices"
	"strings"
)

// The gateway document cannot be reused as a route plan after SD filtering.
// Draw routes only from the compiled policy and the original /32s that must
// stay inside the tunnel for the endpoint veto to work. A route never grants.
func (p *ResourcePolicy) selectedResources(raw Resources) *Resources {
	v := &Resources{DNS: slices.Clone(raw.DNS), Bypass: slices.Clone(raw.Bypass)}
	original := make(map[netip.Prefix]bool, len(raw.Routes))
	for _, r := range raw.Routes {
		original[r] = true
	}
	added := make(map[netip.Prefix]bool)
	add := func(r netip.Prefix) bool {
		if !original[r] {
			return false
		}
		if !added[r] {
			v.Routes = append(v.Routes, r)
			added[r] = true
		}
		return true
	}
	for _, rule := range p.rules {
		for _, r := range rule.Prefixes {
			if !add(r) {
				return nil
			}
		}
		if rule.Domain != "" {
			v.Domains = append(v.Domains, strings.TrimPrefix(strings.TrimPrefix(rule.Domain, "*."), "."))
		}
	}
	for ip := range p.limits {
		if !add(netip.PrefixFrom(ip, 32)) {
			return nil
		}
	}
	for name, addresses := range raw.Hosts {
		for _, ip := range addresses {
			// Keep a guarded name pinned. Deleting it causes a DNS
			// fallback, while the endpoint veto still applies to this IP.
			_, selected := p.limits[ip]
			for _, rule := range p.rules {
				if rule.Domain != "" && domainMatches(rule.Domain, name) {
					selected = true
					break
				}
				for _, pr := range rule.Prefixes {
					if pr.Contains(ip) {
						selected = true
						break
					}
				}
				if selected {
					break
				}
			}
			if !selected {
				continue
			}
			if !add(netip.PrefixFrom(ip, 32)) {
				return nil
			}
			if v.Hosts == nil {
				v.Hosts = map[string][]netip.Addr{}
			}
			v.Hosts[name] = append(v.Hosts[name], ip)
		}
		if len(v.Hosts[name]) != 0 {
			v.Domains = append(v.Domains, name)
		}
	}
	return v
}

func copyForPlan(v *Resources) Resources {
	out := Resources{DNS: slices.Clone(v.DNS), Bypass: slices.Clone(v.Bypass), Domains: slices.Clone(v.Domains), Routes: slices.Clone(v.Routes)}
	if v.Hosts != nil {
		out.Hosts = make(map[string][]netip.Addr, len(v.Hosts))
		for k, ips := range v.Hosts {
			out.Hosts[k] = slices.Clone(ips)
		}
	}
	return out
}
