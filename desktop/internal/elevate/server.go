package elevate

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"github.com/xtaci/smux"

	"uneasyconnect/internal/protocol"
	"uneasyconnect/internal/systemtun"
)

func serve(conn net.Conn, open systemtun.Backend) error {
	defer conn.Close()
	mux, err := smux.Server(conn, muxConfig())
	if err != nil {
		return err
	}
	var wg sync.WaitGroup
	defer wg.Wait()
	defer mux.Close()
	for {
		ctrl, err := mux.AcceptStream()
		if err != nil {
			return nil
		}
		data, err := mux.AcceptStream()
		if err != nil {
			ctrl.Close()
			return nil
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			serveLink(ctrl, &packets{Conn: data}, open)
		}()
	}
}

func validatePlan(req request) (systemtun.Plan, error) {
	if req.Op != "open" || req.Plan == nil || !protocol.ValidHostIP(req.IP) {
		return systemtun.Plan{}, errors.New("invalid TUN setup")
	}
	p := *req.Plan
	// The client expands /0 into non-reserved prefixes before crossing IPC.
	for _, route := range p.Routes {
		if route.Bits() == 0 {
			return p, errors.New("expected normalized TUN routes")
		}
	}
	for _, name := range req.Mappings {
		if name == "." {
			continue
		}
		name = strings.TrimPrefix(name, ".")
		if normalized, err := protocol.NormalizeHost(name); err != nil || normalized != name {
			return p, errors.New("invalid TUN mapping hostname")
		}
	}
	p.Mappings = req.Mappings
	return systemtun.Normalize(p)
}
func allowedRoute(ip, self netip.Addr, p systemtun.Plan) bool {
	if !protocol.ValidHostIP(ip) || ip == self || slices.Contains(p.Exclude, ip) {
		return false
	}
	for _, b := range p.Bypass {
		if b.Contains(ip) {
			return false
		}
	}
	_, err := systemtun.Normalize(systemtun.Plan{Routes: []netip.Prefix{netip.PrefixFrom(ip, 32)}})
	return err == nil
}

func serveLink(ctrl net.Conn, data *packets, open systemtun.Backend) {
	defer ctrl.Close()
	defer data.Close()
	var init request
	if receive(ctrl, &init) != nil {
		return
	}
	var report systemtun.RouteEvents
	if init.Plan != nil {
		init.Plan.Report = report.Record
	}
	p, err := validatePlan(init)
	if err != nil {
		send(ctrl, response{Error: err.Error(), Events: report.Events})
		return
	}
	link, err := open(init.IP, data, p)
	if err == nil && report.Err != nil {
		link.Close()
		err = report.Err
	}
	if err != nil {
		var setup *systemtun.SetupError
		errors.As(err, &setup)
		send(ctrl, response{Error: err.Error(), Setup: setup, Events: report.Events})
		return
	}
	done := make(chan struct{})
	// Preserve the device error before waking the desktop packet reader.
	// Otherwise the stream EOF looks like a retryable VPN disconnect.
	failure := make(chan error, 1)
	var unmap func() error
	cleanup := func() error {
		close(done)
		var err error
		if unmap != nil {
			err = unmap()
		}
		return errors.Join(err, link.Close())
	}
	// EOF (including a crashed GUI) follows the same teardown as a normal close.
	defer func() {
		if cleanup != nil {
			cleanup()
		}
	}()
	go func() {
		select {
		case <-done:
		case err := <-link.Errors():
			failure <- err
			data.Close()
		}
	}()
	if send(ctrl, response{Name: link.InterfaceName(), Events: report.Events}) != nil {
		return
	}
	for {
		var r request
		if receive(ctrl, &r) != nil {
			return
		}
		var opErr error
		var reply response
		switch r.Op {
		case "failure":
			select {
			case opErr = <-failure:
			default:
			}
		case "update":
			updater, ok := link.(systemtun.UpdatableLink)
			if !ok || r.Plan == nil || len(r.Plan.DNS) > 0 || len(p.DNS) > 0 || unmap != nil && !slices.Equal(p.Mappings, r.Mappings) {
				opErr = errors.New("invalid shared TUN update")
				break
			}
			var events systemtun.RouteEvents
			r.Plan.Report = events.Record
			next, e := validatePlan(request{Op: "open", IP: init.IP, Plan: r.Plan, Mappings: r.Mappings})
			if e == nil {
				e = updater.Update(next)
			}
			reply.Events = events.Events
			if e == nil {
				p, report = next, events
				if events.Err != nil {
					return
				}
			}
			opErr = e
		case "route":
			if report.Skipped[r.IP] || !allowedRoute(r.IP, init.IP, p) {
				opErr = errors.New("invalid dynamic TUN route")
				break
			}
			opErr = link.AddRoute(r.IP)
			if opErr == nil {
				data.dynamic.Store(r.IP, true)
			}
		case "unroute":
			if _, ok := data.dynamic.Load(r.IP); !ok {
				opErr = errors.New("invalid dynamic TUN route")
				break
			}
			opErr = link.RemoveRoute(r.IP)
			if opErr == nil {
				data.dynamic.Delete(r.IP)
			}
		case "map":
			if unmap != nil || len(p.Mappings) == 0 || !r.Resolver.Addr().Is4() || !r.Resolver.Addr().IsLoopback() || r.Resolver.Port() == 0 {
				opErr = errors.New("invalid TUN mapping resolver")
				break
			}
			unmap, opErr = link.MapDNS(r.Resolver)
		case "unmap":
			if unmap != nil {
				opErr = unmap()
				unmap = nil
			}
		case "close":
			opErr = cleanup()
			cleanup = nil
		default:
			return
		}
		if opErr != nil {
			reply.Error = opErr.Error()
			errors.As(opErr, &reply.Setup)
			var rollback *systemtun.RouteRollbackError
			reply.RollbackFailed = errors.As(opErr, &rollback)
			reply.NotOwned = errors.Is(opErr, systemtun.ErrRouteNotOwned)
		}
		if send(ctrl, reply) != nil || r.Op == "close" {
			return
		}
	}
}
