package systemtun

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
)

// resolved routes by longest suffix. Keep the original split domains (or
// default route) alongside the mappings, never mix upstreams with the stub.
func installResolved(name string, address netip.AddrPort, domains []string, p Plan, run func(string, ...string) error) (func() error, error) {
	if !address.Addr().IsLoopback() || address.Port() == 0 || len(domains) == 0 {
		return nil, errors.New("invalid local mapping DNS configuration")
	}
	routes := slices.Clone(domains)
	for i, d := range routes {
		if d != "." {
			routes[i] = strings.TrimPrefix(d, ".")
		}
	}
	if len(p.DNS) > 0 {
		if len(p.Domains) == 0 {
			routes = append(routes, ".")
		} else {
			routes = append(routes, p.Domains...)
		}
	}
	slices.Sort(routes)
	args := []string{"domain", name}
	for _, d := range slices.Compact(routes) {
		args = append(args, "~"+d)
	}
	cleanup := func() error { return run("resolvectl", "revert", name) }
	for _, cmd := range [][]string{{"default-route", name, "no"}, args, {"dns", name, address.String()}} {
		if err := run("resolvectl", cmd...); err != nil {
			return nil, errors.Join(err, cleanup())
		}
	}
	return cleanup, nil
}
