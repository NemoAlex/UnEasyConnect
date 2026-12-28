package systemtun

import (
	"errors"
	"net/netip"
	"os"
	"testing"
)

func TestUpdateRollbackAndRetire(t *testing.T) {
	prefix := netip.MustParsePrefix
	old, next, bad := prefix("10.1.0.0/16"), prefix("10.2.0.0/16"), prefix("10.3.0.0/16")
	current := map[netip.Prefix]bool{old: true}
	s := &localLink{Session: &Session{Name: "utun3", local: netip.MustParseAddr("192.0.2.1"), created: map[netip.Prefix]bool{old: true}, failures: make(chan error, 1)}, plan: Plan{Routes: []netip.Prefix{old}}}
	s.ops.add = func(_ string, p netip.Prefix) error {
		if current[p] {
			t.Fatal("re-added existing route", p)
		}
		if p == bad {
			return os.ErrPermission
		}
		current[p] = true
		return nil
	}
	s.remove = func(name string, p netip.Prefix) error {
		if name != "utun3" || !current[p] {
			t.Fatal("removed unowned route", p)
		}
		delete(current, p)
		return nil
	}
	if err := s.Update(Plan{Routes: []netip.Prefix{old, next, bad}}); err == nil || len(current) != 1 || !current[old] {
		t.Fatal(err, current)
	}
	if err := s.Update(Plan{Routes: []netip.Prefix{old, next}}); err != nil || len(current) != 2 || !s.routes.contains(next.Addr()) {
		t.Fatal(err, current)
	}
	if err := s.Update(Plan{Routes: []netip.Prefix{next}}); err != nil || current[old] || s.routes.contains(old.Addr()) {
		t.Fatal(err, current)
	}
	s.remove = func(string, netip.Prefix) error { return os.ErrPermission }
	var rollback *RouteRollbackError
	if err := s.Update(Plan{Routes: []netip.Prefix{old, bad}}); !errors.As(err, &rollback) || s.broken == nil {
		t.Fatal(err)
	}
}
