package systemtun

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"testing"
)

func TestRemoveOnlyOwnedHost(t *testing.T) {
	ip := netip.MustParseAddr("10.4.1.2")
	route := netip.PrefixFrom(ip, 32)
	match := routeInfo{iface: "test", prefix: route}
	var calls int
	var addErr error
	link := &localLink{Session: &Session{Name: "test"}, owned: map[netip.Addr]bool{}, ops: routeOps{
		add:       func(string, netip.Prefix) error { return addErr },
		lookup:    func(context.Context, netip.Addr) (routeInfo, error) { return match, nil },
		effective: func(context.Context, netip.Addr) (string, error) { return "test", nil },
	}, remove: func(n string, r netip.Prefix) error {
		if n != "test" || r != route {
			t.Fatal(n, r)
		}
		calls++
		return nil
	}}
	addErr = os.ErrExist
	if link.AddRoute(ip) != nil || !errors.Is(link.RemoveRoute(ip), ErrRouteNotOwned) {
		t.Fatal("reused route treated as owned")
	}
	addErr = nil
	if err := link.AddRoute(ip); err != nil {
		t.Fatal(err)
	}
	match.iface = "peer"
	if link.RemoveRoute(ip) == nil {
		t.Fatal("removed peer route")
	}
	match.iface = "test"
	match.prefix = netip.PrefixFrom(ip, 24).Masked()
	if link.RemoveRoute(ip) == nil {
		t.Fatal("removed broader prefix")
	}
	match.prefix = route
	if link.RemoveRoute(ip) != nil || calls != 1 || link.RemoveRoute(ip) == nil {
		t.Fatal(calls)
	}
}

func TestDynamicRouteRollback(t *testing.T) {
	ip := netip.MustParseAddr("10.4.1.2")
	for _, failed := range []bool{true, false} {
		adds, removes := 0, 0
		link := &localLink{
			Session: &Session{Name: "test", failures: make(chan error, 1)},
			owned:   map[netip.Addr]bool{},
			ops: routeOps{
				add: func(string, netip.Prefix) error { adds++; return nil },
				lookup: func(context.Context, netip.Addr) (routeInfo, error) {
					return routeInfo{iface: "test", prefix: netip.PrefixFrom(ip, 32)}, nil
				},
				effective: func(context.Context, netip.Addr) (string, error) {
					if adds == 1 {
						return "", context.DeadlineExceeded
					}
					return "test", nil
				},
			},
			remove: func(string, netip.Prefix) error {
				removes++
				if failed {
					return os.ErrPermission
				}
				return nil
			},
		}
		err := link.AddRoute(ip)
		if err == nil || removes != 1 || link.owned[ip] {
			t.Fatal("unverified route recorded", err)
		}
		if !failed {
			if link.AddRoute(ip) != nil || adds != 2 || !link.owned[ip] || len(link.Errors()) != 0 {
				t.Fatal("successful rollback blocked retry")
			}
			continue
		}
		if len(link.Errors()) != 1 {
			t.Fatal("missing failure notification")
		}
		for _, e := range []error{err, link.AddRoute(ip), link.AddRoute(ip.Next()), link.RemoveRoute(ip), <-link.Errors()} {
			var rollback *RouteRollbackError
			if !errors.As(e, &rollback) || !errors.Is(e, os.ErrPermission) {
				t.Fatal("rollback failure not preserved", e)
			}
		}
		if adds != 1 || removes != 1 {
			t.Fatal("route operations continued on failed link")
		}
	}
}
