package elevate

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"

	"github.com/xtaci/smux"

	"uneasyconnect/internal/protocol"
	"uneasyconnect/internal/systemtun"
)

// Pool holds one helper while any desktop TUN connection (including a retry)
// is active. SOCKS connections never acquire a lease.
type Pool struct {
	mu     sync.Mutex
	active *helper
	launch func(context.Context) (net.Conn, error)
}
type helper struct {
	mux    *smux.Session
	ready  chan struct{}
	cancel context.CancelFunc
	err    error
	refs   int
	pair   sync.Mutex
}

func (p *Pool) Acquire(ctx context.Context) (systemtun.Backend, func(), error) {
	if p.launch == nil && privileged() {
		if err := systemtun.CheckSupport(); err != nil {
			return nil, nil, err
		}
		return systemtun.OpenLocal, func() {}, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	// Coalesce simultaneous prompts. Each caller can cancel independently.
	p.mu.Lock()
	h := p.active
	if h == nil {
		start := p.launch
		if start == nil {
			start = launch
		}
		auth, cancel := context.WithCancel(context.Background())
		h = &helper{ready: make(chan struct{}), cancel: cancel}
		p.active = h
		go func() {
			defer close(h.ready)
			defer cancel()
			conn, err := start(auth)
			if err != nil {
				h.err = err
				return
			}
			h.mux, h.err = smux.Client(conn, muxConfig())
			if h.err != nil {
				conn.Close()
			}
		}()
	}
	h.refs++
	p.mu.Unlock()
	release := sync.OnceFunc(func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		h.refs--
		if h.refs == 0 {
			p.active = nil
			h.cancel()
			<-h.ready
			if h.mux != nil {
				h.mux.Close()
			}
		}
	})
	select {
	case <-ctx.Done():
		release()
		return nil, nil, ctx.Err()
	case <-h.ready:
		if h.err != nil {
			release()
			return nil, nil, h.err
		}
		return h.open, release, nil
	}
}

type remoteLink struct {
	name     string
	mu       sync.Mutex
	ctrl     net.Conn
	packets  *packets
	tunnel   systemtun.PacketTunnel
	failures chan error
	wg       sync.WaitGroup
}

func (h *helper) streams() (net.Conn, net.Conn, error) {
	h.pair.Lock()
	defer h.pair.Unlock()
	ctrl, err := h.mux.OpenStream()
	if err != nil {
		return nil, nil, err
	}
	data, err := h.mux.OpenStream()
	if err != nil {
		ctrl.Close()
		return nil, nil, err
	}
	return ctrl, data, nil
}
func (h *helper) open(ip netip.Addr, tunnel systemtun.PacketTunnel, p systemtun.Plan) (systemtun.Link, error) {
	ctrl, data, err := h.streams()
	if err != nil {
		return nil, err
	}
	reply, err := call(ctrl, request{Op: "open", IP: ip, Plan: &p, Mappings: p.Mappings})
	if p.Report != nil {
		for _, event := range reply.Events {
			p.Report(event)
		}
	}
	if err != nil {
		ctrl.Close()
		data.Close()
		return nil, fmt.Errorf("创建系统 TUN 失败：%w", err)
	}
	link := &remoteLink{name: reply.Name, ctrl: ctrl, packets: &packets{Conn: data}, tunnel: tunnel, failures: make(chan error, 2)}
	link.wg.Add(2)
	go link.pump(link.packets, tunnel)
	go link.pump(tunnel, link.packets)
	return link, nil
}
func (l *remoteLink) pump(src, dst systemtun.PacketTunnel) {
	defer l.wg.Done()
	buf := make([]byte, protocol.MaxPacketSize)
	for {
		b, err := protocol.ReadPacketInto(src, buf)
		if src == l.packets && errors.Is(err, io.EOF) {
			// Only use a reply from the helper, not a control transport error.
			l.mu.Lock()
			reply, failure := call(l.ctrl, request{Op: "failure"})
			l.mu.Unlock()
			if reply.Error != "" {
				err = failure
			}
		}
		if err == nil {
			err = dst.WritePacket(b)
		}
		if err != nil {
			l.failures <- fmt.Errorf("TUN 数据通道：%w", err)
			return
		}
	}
}
func (l *remoteLink) InterfaceName() string { return l.name }
func (l *remoteLink) Errors() <-chan error  { return l.failures }
func (l *remoteLink) command(r request) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, err := call(l.ctrl, r)
	return err
}
func (l *remoteLink) Update(p systemtun.Plan) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	reply, err := call(l.ctrl, request{Op: "update", Plan: &p, Mappings: p.Mappings})
	if p.Report != nil {
		for _, event := range reply.Events {
			p.Report(event)
		}
	}
	return err
}
func (l *remoteLink) RemoveRoute(ip netip.Addr) error {
	return l.command(request{Op: "unroute", IP: ip})
}
func (l *remoteLink) AddRoute(ip netip.Addr) error { return l.command(request{Op: "route", IP: ip}) }
func (l *remoteLink) MapDNS(addr netip.AddrPort) (func() error, error) {
	if err := l.command(request{Op: "map", Resolver: addr}); err != nil {
		return nil, err
	}
	return func() error { return l.command(request{Op: "unmap"}) }, nil
}
func (l *remoteLink) Close() error {
	err := l.command(request{Op: "close"})
	l.ctrl.Close()
	l.packets.Close()
	err = errors.Join(err, l.tunnel.Close())
	l.wg.Wait()
	return err
}
