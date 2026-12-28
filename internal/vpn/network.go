package vpn

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"

	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"

	vpnproto "uneasyconnect/internal/protocol"
)

// A domain-aware packet transport may need an internal destination to keep
// two hostnames on a shared IPv4 address distinct after the socket is opened.
type packetRouter interface {
	PrepareProxy(local netip.Addr, dns []netip.Addr)
	ProxyTarget(protocol, host string, port int, mapped bool, lookup func() (netip.Addr, error)) (netip.Addr, error)
}

type Network struct {
	network  *netstack.Net
	resolver *HostResolver
	device   tun.Device
	tunnel   *vpnproto.Tunnel
	router   packetRouter
	once     sync.Once
	errors   chan error
	done     chan struct{}
	wg       sync.WaitGroup
}

func New(t *vpnproto.Tunnel, dns []netip.Addr, hosts ...map[string][]netip.Addr) (*Network, error) {
	device, network, err := netstack.CreateNetTUN([]netip.Addr{t.IP}, dns, 1400)
	if err != nil {
		return nil, err
	}
	resolver, err := NewHostResolver(network.LookupContextHost, t.Policy, hosts...)
	if err != nil {
		device.Close()
		return nil, err
	}
	n := &Network{resolver: resolver, network: network, device: device, tunnel: t, errors: make(chan error, 2), done: make(chan struct{})}
	if router, ok := t.PacketConn.(packetRouter); ok {
		router.PrepareProxy(t.IP, dns)
		n.router = router
	}
	n.wg.Add(2)
	go func() {
		defer n.wg.Done()
		buf := [][]byte{make([]byte, 65535)}
		sizes := make([]int, 1)
		draining := false
		for {
			_, err := device.Read(buf, sizes, 0)
			if err != nil {
				n.fail(err)
				return
			}
			// netTun's output channel is unbuffered. TCP can still emit an
			// ACK while holding its endpoint lock during shutdown. Keep a
			// reader until device.Close finishes aborting those endpoints.
			if draining {
				continue
			}
			select {
			case <-n.done:
				draining = true
				continue
			default:
			}
			if err = t.WritePacket(buf[0][:sizes[0]]); err != nil {
				n.fail(err)
				draining = true
			}
		}
	}()
	go func() {
		defer n.wg.Done()
		buf := make([]byte, 65535)
		batch := make([][]byte, 1)
		for {
			p, err := t.ReadPacketInto(buf)
			if err != nil {
				n.fail(err)
				return
			}
			batch[0] = p
			if _, err = device.Write(batch, 0); err != nil {
				n.fail(err)
				return
			}
		}
	}()
	return n, nil
}
func (n *Network) fail(err error) {
	select {
	case <-n.done:
		return
	default:
	}
	select {
	case n.errors <- err:
	default:
	}
}
func (n *Network) Errors() <-chan error { return n.errors }
func (n *Network) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	select {
	case <-n.done:
		return nil, net.ErrClosed
	default:
	}
	if network != "tcp" && network != "tcp4" && network != "udp" && network != "udp4" {
		return nil, errors.New("only IPv4 TCP/UDP supported by local proxy")
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	protocol := strings.TrimSuffix(network, "4")
	if n.router != nil || protocol == "tcp" && n.tunnel.StreamDial != nil {
		number, err := strconv.ParseUint(port, 10, 16)
		if err != nil || number == 0 {
			return nil, errors.New("invalid proxy port")
		}
		dest, parseErr := netip.ParseAddr(host)
		if parseErr != nil {
			host, err = vpnproto.NormalizeHost(host)
			if err != nil {
				return nil, err
			}
		} else if !dest.Is4() {
			return nil, errors.New("only IPv4 supported by local proxy")
		}
		// A stream dialer can use a domain directly. If it requests L3, keep
		// the exact address it checked, including for rotating host mappings.
		lookup := sync.OnceValues(func() (netip.Addr, error) {
			if dest.Is4() {
				return dest, nil
			}
			return n.resolver.Lookup(ctx, host)
		})
		mapped := len(n.resolver.hosts[host]) > 0
		if protocol == "tcp" && n.tunnel.StreamDial != nil {
			conn, err := n.tunnel.StreamDial(ctx, host, int(number), mapped, lookup)
			if !errors.Is(err, vpnproto.ErrStreamUnhandled) {
				return conn, err
			}
		}
		var ip netip.Addr
		if n.router != nil {
			ip, err = n.router.ProxyTarget(protocol, host, int(number), mapped, lookup)
		} else {
			ip, err = lookup()
		}
		if err != nil {
			return nil, err
		}
		address = net.JoinHostPort(ip.String(), port)
	} else if _, err := netip.ParseAddr(host); err != nil {
		ip, err := n.resolver.Lookup(ctx, host)
		if err != nil {
			return nil, err
		}
		address = net.JoinHostPort(ip.String(), port)
	}
	if network == "tcp" {
		network = "tcp4"
	}
	if network == "udp" {
		network = "udp4"
	}
	return n.network.DialContext(ctx, network, address)
}
func (n *Network) Close() error {
	n.once.Do(func() { close(n.done); n.tunnel.Close(); n.device.Close(); n.wg.Wait() })
	return nil
}
