package protocol

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"uneasyconnect/internal/resourceinfo"
)

type Client interface {
	Close()
	Login(context.Context, string, string) error
	OpenTunnel(context.Context) (*Tunnel, error)
	Resources() (Resources, error)
}
type Resources struct {
	Hosts   map[string][]netip.Addr
	Bypass  []netip.Prefix // Destination networks to keep outside automatic VPN routes.
	Routes  []netip.Prefix
	DNS     []netip.Addr
	Domains []string
}

// ErrStreamUnhandled requests packet transport for the same resolved target.
var ErrStreamUnhandled = errors.New("stream dialer declined")

// StreamDialFunc can dial a domain directly or resolve it with the VPN resolver.
// mapped lets an explicit host mapping take priority over remote resolution.
type StreamDialFunc func(ctx context.Context, host string, port int, mapped bool, lookup func() (netip.Addr, error)) (net.Conn, error)

type DomainLearner interface {
	Learn(string, netip.Addr, uint32) error
}

type RoutePolicy interface {
	DomainLearner
	Allow([]byte) bool
	AllowsDestination(netip.Addr, byte, uint16) bool
	MatchesDomain(string, byte, uint16) bool
	SetDNS([]netip.Addr)
	Restricted() bool
	RestrictedAddresses() []netip.Addr
	RestrictedDNS([]netip.Addr) bool
	TCPMatcher() func(string, uint16) bool
	SetRouteHandler(func(netip.Addr) error)
	ExpireRoutes(time.Time, func(netip.Addr) error)
	DebugRouteRules(context.Context, []netip.Prefix)
}

// Tunnel contains only the data plane, optional policy and display metadata.
// Each transport owns its login, heartbeat and session shutdown semantics.
type Tunnel struct {
	ResourceInfo   []resourceinfo.Entry
	Policy         RoutePolicy
	PacketConn     io.ReadWriteCloser
	StreamDial     StreamDialFunc
	IP             netip.Addr
	StartKeepAlive func()
	once           sync.Once
}

func (t *Tunnel) Close() error {
	t.once.Do(func() {
		if t.PacketConn != nil {
			t.PacketConn.Close()
		}
	})
	return nil
}
func (t *Tunnel) ReadPacket() ([]byte, error) { return t.ReadPacketInto(make([]byte, MaxPacketSize)) }
func (t *Tunnel) ReadPacketInto(b []byte) ([]byte, error) {
	if len(b) < MaxPacketSize {
		return nil, io.ErrShortBuffer
	}
	n, err := t.PacketConn.Read(b[:MaxPacketSize])
	return b[:n], err
}
func (t *Tunnel) WritePacket(p []byte) error {
	n, err := t.PacketConn.Write(p)
	if err == nil && n != len(p) {
		return io.ErrShortWrite
	}
	return err
}
func (t *Tunnel) AllowsPacket(p []byte) bool { return t.Policy != nil && t.Policy.Allow(p) }
func (t *Tunnel) SessionErrors() <-chan error {
	if s, ok := t.PacketConn.(interface{ SessionErrors() <-chan error }); ok {
		return s.SessionErrors()
	}
	return nil
}
func (t *Tunnel) SessionTerminated() bool {
	s, ok := t.PacketConn.(interface{ SessionTerminated() bool })
	return ok && s.SessionTerminated()
}
func (t *Tunnel) DebugRouteRules(ctx context.Context, affected []netip.Prefix) {
	if t.Policy != nil {
		t.Policy.DebugRouteRules(ctx, affected)
	}
}
