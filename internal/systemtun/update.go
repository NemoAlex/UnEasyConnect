package systemtun

import (
	"errors"
	"net/netip"
)

// An updatable link keeps the same device and packet pumps as members join
// and leave. Only routes installed by this link can be retired.
type UpdatableLink interface {
	Link
	Update(Plan) error
}

func trackAdds(ops routeOps, previous, created map[netip.Prefix]bool) routeOps {
	add := ops.add
	ops.add = func(name string, r netip.Prefix) error {
		if previous[r] {
			created[r] = true
			return nil
		}
		err := add(name, r)
		if err == nil {
			created[r] = true
		}
		return err
	}
	return ops
}

// Update applies a normalized union of VPN routes. The shared loopback
// resolver is registered separately with MapDNS. Install and verify new
// prefixes before retiring any old ones, including split routes and pins.
func (s *localLink) Update(plan Plan) error {
	s.routeMu.Lock()
	defer s.routeMu.Unlock()
	if s.broken != nil {
		return s.broken
	}
	if len(plan.DNS) != 0 || len(s.plan.DNS) != 0 || len(s.owned) != 0 {
		return errors.New("cannot replace a standalone TUN plan")
	}
	next, err := Normalize(plan)
	if err != nil {
		return err
	}
	created := make(map[netip.Prefix]bool)
	skipped, err := trackAdds(s.ops, s.created, created).apply(s.Name, s.local, next)
	retire, keep := s.created, created
	if err != nil {
		retire, keep = created, s.created
	}
	var cleanup error
	for r := range retire {
		if !keep[r] {
			// Every platform specifies both the exact prefix and this
			// device when deleting. Borrowed routes never enter created.
			cleanup = errors.Join(cleanup, s.remove(s.Name, r))
		}
	}
	if cleanup != nil {
		s.broken = &RouteRollbackError{Err: errors.Join(err, cleanup)}
		s.fail(s.broken)
		return s.broken
	}
	if err != nil {
		return err
	}
	next.Report = nil
	s.filterMu.Lock()
	s.created, s.plan, s.active = created, next, &next
	s.routes, s.skipped = newRouteIndex(next.Routes), skipped
	s.filterMu.Unlock()
	return nil
}
