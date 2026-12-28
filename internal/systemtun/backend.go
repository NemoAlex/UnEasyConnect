package systemtun

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"
)

// A borrowed route stays reserved for the link's lifetime. Retrying its
// removal cannot establish ownership.
var ErrRouteNotOwned = errors.New("not an owned dynamic route")

// RouteRollbackError means a host route may still exist after a failed add.
// The caller must keep the address reserved until this link has closed.
type RouteRollbackError struct{ Err error }

func (e *RouteRollbackError) Error() string { return e.Err.Error() }
func (e *RouteRollbackError) Unwrap() error { return e.Err }

// Backend is scoped to the lifetime of a connection, including retries.
// A Link owns one attempt's interface and its network settings.
type Backend func(netip.Addr, PacketTunnel, Plan) (Link, error)

type Link interface {
	InterfaceName() string
	Errors() <-chan error
	AddRoute(netip.Addr) error
	RemoveRoute(netip.Addr) error
	MapDNS(netip.AddrPort) (func() error, error)
	Close() error
}

type localLink struct {
	*Session
	plan    Plan
	routeMu sync.Mutex
	broken  *RouteRollbackError
	owned   map[netip.Addr]bool
	ops     routeOps
	remove  func(string, netip.Prefix) error
}

func OpenLocal(ip netip.Addr, transport PacketTunnel, plan Plan) (Link, error) {
	s, err := Open(ip, transport, plan)
	if err != nil {
		return nil, err
	}
	return &localLink{Session: s, plan: plan, ops: systemRoutes(), remove: removeHost, owned: make(map[netip.Addr]bool)}, nil
}
func (s *localLink) InterfaceName() string { return s.Name }
func (s *localLink) AddRoute(ip netip.Addr) error {
	s.routeMu.Lock()
	defer s.routeMu.Unlock()
	if s.broken != nil {
		return s.broken
	}
	if s.skipped[ip] != "" {
		return fmt.Errorf("%s 正由其他 VPN 或网络工具使用，暂时无法通过当前 VPN 访问该地址。", ip)
	}
	if s.plan.Contains(ip) || !ip.Is4() || IsReserved(ip) {
		return fmt.Errorf("invalid dynamic TUN route")
	}
	if s.owned[ip] {
		return nil
	}
	return s.installHost(ip)
}
func (s *localLink) MapDNS(addr netip.AddrPort) (func() error, error) {
	return ConfigureMappingDNS(s.Name, addr, s.plan.Mappings, s.plan)
}
