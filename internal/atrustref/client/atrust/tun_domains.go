package atrust

import (
	"context"
	"encoding/binary"
	"errors"
	"hash/fnv"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"uneasyconnect/internal/atrustref/client"
	"uneasyconnect/internal/atrustref/resolve"
)

// Hosts contains explicit user overrides. Gateway mappings stay on the
// individual grants until the packet's protocol and port are known.
type TUNOptions struct {
	Pool    netip.Prefix
	Names   []string
	Hosts   map[string][]netip.Addr
	Resolve func(context.Context, string) (netip.Addr, error)
	AllowIP func(netip.Addr) bool
	Routed  func(netip.Addr) bool
}

type tunTarget struct {
	name string
	real netip.Addr
	slot int
}

type tunDomains struct {
	TUNOptions
	rules    client.DomainResources
	mu       sync.RWMutex
	byIP     map[netip.Addr]tunTarget
	byName   map[tunTarget]netip.Addr
	rotation map[string]int
}

func newTUNDomains(o TUNOptions, rules client.DomainResources) *tunDomains {
	if o.Routed != nil {
		// Apply this session's routes without mutating the original grants.
		// Keep an empty mapping if all addresses were filtered, so that
		// a blocked service can never fall back to DNS or a wildcard.
		rules = maps.Clone(rules)
		for name, grants := range rules {
			grants = slices.Clone(grants)
			for i, r := range grants {
				if r.Mapping != nil {
					ips := slices.DeleteFunc(slices.Clone(r.Mapping.IPs), func(ip netip.Addr) bool {
						return !o.Routed(ip) || o.AllowIP != nil && !o.AllowIP(ip)
					})
					grants[i].Mapping = &client.DomainMapping{IPs: ips}
				}
			}
			rules[name] = grants
		}
	}
	return &tunDomains{TUNOptions: o, rules: rules, byIP: make(map[netip.Addr]tunTarget), byName: make(map[tunTarget]netip.Addr), rotation: make(map[string]int)}
}

func (b *TUNConn) MappingNames() []string { return b.domains.Names }

func (d *tunDomains) target(ip netip.Addr) (tunTarget, bool) {
	if !d.Pool.Contains(ip) {
		return tunTarget{}, false
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.byIP[ip], true
}

func (d *tunDomains) next(host string, count int) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	slot := d.rotation[host] % count
	d.rotation[host] = (slot + 1) % count
	return slot
}

// Lookup is called only by the session's local mapping DNS listener. Virtual
// addresses are never reused in a session, even when upstream DNS rotates.
func (b *TUNConn) Lookup(ctx context.Context, host string) (netip.Addr, error) {
	d := b.domains
	if b.ctx.Err() != nil {
		return netip.Addr{}, net.ErrClosed
	}
	if !d.Pool.Addr().Is4() || d.Pool.Bits() < 15 || d.Pool.Bits() > 30 || host == "" {
		return netip.Addr{}, client.ErrResourceNotFound
	}
	var needReal, gateway, known bool
	slots := 0
	for name := host; ; {
		for _, r := range d.rules[name] {
			if r.AppID == "" {
				continue
			}
			known = true
			if r.Mapping != nil {
				slots = max(slots, len(r.Mapping.IPs))
				continue
			}
			if (r.Protocol == "tcp" || r.Protocol == "all") && !r.EnableTCPPrefL3 && r.AddrPretend {
				gateway = true
			}
			if r.Protocol != "tcp" || r.EnableTCPPrefL3 || !r.AddrPretend {
				needReal = true
			}
		}
		i := strings.IndexByte(name[1:], '.')
		if i < 0 {
			break
		}
		name = name[i+1:]
	}
	if !known {
		return netip.Addr{}, client.ErrResourceNotFound
	}
	target := tunTarget{name: host}
	if ips, mapped := d.Hosts[host]; mapped {
		if len(ips) == 0 {
			return netip.Addr{}, client.ErrResourceNotFound
		}
		target.real = ips[d.next(host, len(ips))]
	} else {
		if slots > 0 {
			target.slot = d.next(host, slots)
		}
		if needReal && d.Resolve != nil {
			resolveCtx, cancel := context.WithCancel(ctx)
			stop := context.AfterFunc(b.ctx, cancel)
			ip, err := d.Resolve(resolveCtx, host)
			stop()
			cancel()
			if err != nil && !gateway && slots == 0 {
				return netip.Addr{}, err
			}
			if err == nil {
				target.real = ip
			}
		}
	}
	if b.ctx.Err() != nil {
		return netip.Addr{}, net.ErrClosed
	}
	if target.real.IsValid() && d.AllowIP != nil && !d.AllowIP(target.real) {
		if slots == 0 || len(d.Hosts[host]) > 0 {
			return netip.Addr{}, client.ErrResourceNotFound
		}
		target.real = netip.Addr{}
	}
	if !target.real.Is4() && !gateway && slots == 0 {
		if !needReal {
			return netip.Addr{}, client.ErrResourceNotFound
		}
		return netip.Addr{}, errors.New("aTrust domain requires a VPN IPv4 mapping")
	}
	if err := ctx.Err(); err != nil {
		return netip.Addr{}, err
	}
	return d.allocate(target)
}

// A cached alias must keep its rotation slot for the lifetime of a flow.
func (d *tunDomains) allocate(target tunTarget) (netip.Addr, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if ip, ok := d.byName[target]; ok {
		return ip, nil
	}
	// Start each search at a stable slot, so the order of the first DNS
	// queries after reconnect doesn't normally change cached addresses.
	size := uint32(1)<<(32-d.Pool.Bits()) - 2
	if uint32(len(d.byIP)) >= size {
		return netip.Addr{}, errors.New("aTrust domain address pool exhausted")
	}
	hash := fnv.New32a()
	hash.Write([]byte(target.name))
	hash.Write(target.real.AsSlice())
	if target.slot != 0 {
		hash.Write(binary.BigEndian.AppendUint32(nil, uint32(target.slot)))
	}
	raw := d.Pool.Masked().Addr().As4()
	base := binary.BigEndian.Uint32(raw[:])
	for slot := hash.Sum32() % size; ; slot = (slot + 1) % size {
		binary.BigEndian.PutUint32(raw[:], base+1+slot)
		ip := netip.AddrFrom4(raw)
		if _, used := d.byIP[ip]; !used {
			d.byName[target] = ip
			d.byIP[ip] = target
			return ip, nil
		}
	}
}

// The same DNS reply can be used for several distinct TCP and UDP services.
func (d *tunDomains) service(a tunTarget, protocol string, port int) (tunTarget, client.DomainResource) {
	rule, _ := d.rules.Select(a.name, protocol, port)
	switch {
	case len(d.Hosts[a.name]) > 0:
		rule.AddrPretend = false
	case rule.Mapping != nil:
		ips := rule.Mapping.IPs
		if len(ips) == 0 {
			return tunTarget{}, client.DomainResource{}
		}
		a.real = ips[a.slot%len(ips)]
		rule.AddrPretend = false
	case protocol == "tcp" && rule.AddrPretend && !rule.EnableTCPPrefL3:
		a.real = netip.Addr{}
	}
	return a, rule
}

func (b *TUNConn) shortTarget(ip netip.Addr, port int) (context.Context, *net.TCPAddr, bool) {
	addr := &net.TCPAddr{IP: net.IP(ip.AsSlice()), Port: port}
	a, alias := b.domains.target(ip)
	if !alias {
		rule, ok := matchTCPIPResource(b.client.resourceIndex, addr)
		return b.ctx, addr, ok && rule.AppID != ""
	}
	if a.name == "" {
		return nil, nil, false
	}
	a, rule := b.domains.service(a, "tcp", port)
	if rule.AppID == "" || rule.EnableTCPPrefL3 {
		return nil, nil, false
	}
	if !rule.AddrPretend && !a.real.Is4() {
		return nil, nil, false
	}
	addr.IP = net.IPv4zero
	if !rule.AddrPretend {
		addr.IP = net.IP(a.real.AsSlice())
	}
	ctx := context.WithValue(b.ctx, resolve.ContextKeyDomainResource, rule)
	ctx = context.WithValue(ctx, resolve.ContextKeyResolveHost, a.name)
	return ctx, addr, true
}
