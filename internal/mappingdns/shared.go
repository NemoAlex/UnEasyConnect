package mappingdns

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"sync"

	"uneasyconnect/internal/protocol"
)

type Listener interface {
	Address() netip.AddrPort
	Errors() <-chan error
	Close() error
}

// NRPT selects a server by IP, without a per-rule port. Share only the
// sockets: every exact hostname retains its own session's resource policy.
var windowsDNS sharedDNS

func StartTUN(ctx context.Context, hosts map[string][]netip.Addr, upstream []netip.Addr, policy protocol.DomainLearner, dynamic ...Dynamic) (Listener, error) {
	if runtime.GOOS != "windows" {
		return Start(ctx, hosts, upstream, policy, dynamic...)
	}
	return windowsDNS.acquire(hosts, policy, netip.MustParseAddrPort("127.0.0.53:53"), dynamic...)
}

type sharedDNS struct {
	mu      sync.Mutex
	server  *Server
	clients map[*registration]bool
	failure error
}

type registration struct {
	owner    *sharedDNS
	address  netip.AddrPort
	domains  []string
	failures chan error
}

func (r *registration) Address() netip.AddrPort { return r.address }
func (r *registration) Errors() <-chan error    { return r.failures }
func (r *registration) Close() error {
	d := r.owner
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.clients[r] {
		return nil
	}
	delete(d.clients, r)
	s := d.server
	s.mu.Lock()
	for _, h := range r.domains {
		delete(s.resolvers, h)
	}
	s.mu.Unlock()
	if len(d.clients) == 0 {
		d.server = nil
		d.failure = nil
		return s.Close()
	}
	return nil
}

func (d *sharedDNS) acquire(hosts map[string][]netip.Addr, policy protocol.DomainLearner, addr netip.AddrPort, dynamic ...Dynamic) (*registration, error) {
	resolvers, err := mappingResolvers(hosts, policy, dynamic)
	if err != nil {
		return nil, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.failure != nil {
		return nil, d.failure
	}
	if d.server == nil {
		s, err := listen(context.Background(), addr, make(map[string]resolver), nil)
		if err != nil {
			return nil, fmt.Errorf("cannot bind local mapping DNS %s (requires free TCP and UDP ports): %w", addr, err)
		}
		d.server = s
		d.clients = make(map[*registration]bool)
		go d.watch(s)
	}
	s := d.server
	s.mu.Lock()
	defer s.mu.Unlock()
	r := &registration{owner: d, address: s.Address(), failures: make(chan error, 1)}
	for h := range resolvers {
		if s.resolvers[h] != nil {
			return nil, errors.New("duplicate DNS mapping: " + h)
		}
		r.domains = append(r.domains, h)
	}
	for _, h := range r.domains {
		s.resolvers[h] = resolvers[h]
	}
	d.clients[r] = true
	return r, nil
}

func (d *sharedDNS) watch(s *Server) {
	select {
	case <-s.ctx.Done():
		return
	case err := <-s.Errors():
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.server == s {
			d.failure = err
			for r := range d.clients {
				r.failures <- err
			}
		}
	}
}
