package systemtun

import (
	"cmp"
	"net/netip"
	"slices"
)

// Masked CIDRs are either disjoint or nested. In address order with
// parents first, only the last accepted prefix can cover the next one.
func disjointPrefixes(routes []netip.Prefix) []netip.Prefix {
	slices.SortFunc(routes, func(a, b netip.Prefix) int {
		if d := a.Addr().Compare(b.Addr()); d != 0 {
			return d
		}
		return cmp.Compare(a.Bits(), b.Bits())
	})
	keep := routes[:0]
	for _, r := range routes {
		if len(keep) == 0 || !keep[len(keep)-1].Contains(r.Addr()) {
			keep = append(keep, r)
		}
	}
	return keep
}

// The index is immutable and omits redundant guarded pins. The original
// plan remains intact for OS installation and ownership checks.
type routeIndex []netip.Prefix

func newRouteIndex(routes []netip.Prefix) routeIndex {
	return disjointPrefixes(slices.Clone(routes))
}
func (index routeIndex) contains(ip netip.Addr) bool {
	lo, hi := 0, len(index)
	for lo < hi {
		mid := (lo + hi) / 2
		if ip.Less(index[mid].Addr()) {
			hi = mid
		} else {
			lo = mid + 1
		}
	}
	return lo > 0 && index[lo-1].Contains(ip)
}
