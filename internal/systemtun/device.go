package systemtun

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"slices"
	"sync"

	"golang.zx2c4.com/wireguard/tun"

	"uneasyconnect/internal/protocol"
)

// Covers Darwin's four-byte prefix and Linux's ten-byte virtio header.
const packetHeadroom = 16

type PacketTunnel = protocol.PacketTunnel
type Session struct {
	filterMu sync.RWMutex
	active   *Plan
	local    netip.Addr
	created  map[netip.Prefix]bool
	routes   routeIndex
	Name     string
	skipped  map[netip.Addr]string
	device   tun.Device
	tunnel   PacketTunnel
	dnsClose func() error
	once     sync.Once
	wg       sync.WaitGroup
	done     chan struct{}
	failures chan error
	closeErr error
}

func Open(ip netip.Addr, transport PacketTunnel, plan Plan) (*Session, error) {
	plan, err := Normalize(plan)
	if err != nil {
		return nil, err
	}
	if slices.Contains(plan.Guarded, ip) {
		return nil, ErrGuardedRoute
	}
	device, name, err := createDevice(ip, plan)
	if err != nil {
		return nil, err
	}
	created := make(map[netip.Prefix]bool)
	ops := trackAdds(systemRoutes(), nil, created)
	skipped, err := ops.apply(name, ip, plan)
	if err != nil {
		device.Close()
		return nil, err
	}
	s := &Session{created: created, local: ip, routes: newRouteIndex(plan.Routes), Name: name, skipped: skipped, device: device, tunnel: transport, done: make(chan struct{}), failures: make(chan error, 3)}
	s.dnsClose, err = configureDNS(name, plan)
	if err != nil {
		device.Close()
		return nil, err
	}
	s.wg.Add(3)
	go func() {
		defer s.wg.Done()
		for {
			select {
			case <-s.done:
				return
			case _, ok := <-device.Events():
				if !ok {
					return
				}
			}
		}
	}()
	go func() {
		defer s.wg.Done()
		batch := device.BatchSize()
		if batch < 1 {
			batch = 1
		}
		buf := make([][]byte, batch)
		for i := range buf {
			buf[i] = make([]byte, 65535+packetHeadroom)
		}
		sizes := make([]int, batch)
		dropped := 0
		for {
			n, err := device.Read(buf, sizes, packetHeadroom)
			if err != nil {
				s.fail(err)
				return
			}
			if n == 0 {
				continue
			}
			for i := 0; i < n; i++ {
				p := buf[i][packetHeadroom : packetHeadroom+sizes[i]]
				if !s.allowPacket(p, ip, plan) {
					dropped++
					if dropped <= 3 {
						log.Print("TUN ignored local/out-of-route packet (not sent to VPN)")
					}
					continue
				}
				if err = transport.WritePacket(p); err != nil {
					s.fail(err)
					return
				}
			}
		}
	}()
	go func() {
		defer s.wg.Done()
		buf := make([]byte, protocol.MaxPacketSize+packetHeadroom)
		batch := make([][]byte, 1)
		for {
			p, err := protocol.ReadPacketInto(transport, buf[packetHeadroom:])
			if err != nil {
				s.fail(err)
				return
			}
			batch[0] = buf[:packetHeadroom+len(p)]
			if _, err = device.Write(batch, packetHeadroom); err != nil {
				s.fail(err)
				return
			}
		}
	}()
	return s, nil
}

func (s *Session) fail(err error) {
	select {
	case <-s.done:
		return
	default:
	}
	select {
	case s.failures <- fmt.Errorf("system TUN: %w", err):
	default:
	}
}
func (s *Session) Errors() <-chan error { return s.failures }
func (s *Session) Close() error {
	s.once.Do(func() {
		close(s.done)
		if s.dnsClose != nil {
			s.closeErr = s.dnsClose()
		}
		s.closeErr = errors.Join(s.closeErr, s.tunnel.Close(), s.device.Close())
		s.wg.Wait()
	})
	return s.closeErr
}

// A utun also receives interface-local discovery traffic. Forward only packets
// belonging to this VPN, never packets addressed to the virtual interface itself.
func validOutbound(p []byte, ip netip.Addr) bool {
	if len(p) < 20 || p[0]>>4 != 4 || int(p[0]&15)*4 < 20 || int(p[0]&15)*4 > len(p) || int(binary.BigEndian.Uint16(p[2:4])) != len(p) {
		return false
	}
	src := netip.AddrFrom4([4]byte{p[12], p[13], p[14], p[15]})
	dst := netip.AddrFrom4([4]byte{p[16], p[17], p[18], p[19]})
	if src != ip || dst == ip || dst.IsMulticast() || dst.IsLoopback() || dst.IsUnspecified() {
		return false
	}
	return true
}

func allowOutbound(p []byte, ip netip.Addr, routes []netip.Prefix) bool {
	if !validOutbound(p, ip) {
		return false
	}
	dst := netip.AddrFrom4([4]byte(p[16:20]))
	for _, route := range routes {
		if route.Contains(dst) {
			return true
		}
	}
	return false
}

// The original gateway ACL may still allow a destination ceded to a peer.
// Never let a dynamic grant reintroduce such an address on this interface.
func (s *Session) allowPacket(packet []byte, self netip.Addr, plan Plan) bool {
	s.filterMu.RLock()
	defer s.filterMu.RUnlock()
	if s.active != nil {
		plan = *s.active
	}
	if !validOutbound(packet, self) {
		return false
	}
	dst := netip.AddrFrom4([4]byte(packet[16:20]))
	if s.skipped[dst] != "" {
		return false
	}
	if s.routes.contains(dst) || s.routes == nil && plan.Contains(dst) {
		return true
	}
	policy, ok := s.tunnel.(interface{ AllowsPacket([]byte) bool })
	if !ok || IsReserved(dst) || slices.ContainsFunc(plan.Bypass, func(r netip.Prefix) bool { return r.Contains(dst) }) ||
		slices.ContainsFunc(plan.Exclude, func(ip netip.Addr) bool { return ip.Unmap() == dst }) {
		return false
	}
	return policy.AllowsPacket(packet)
}
