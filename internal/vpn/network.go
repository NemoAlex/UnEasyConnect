package vpn

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"

	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
	"uneasyconnect/internal/easyconnect"
)

type Network struct {
	network  *netstack.Net
	resolver *HostResolver
	device   tun.Device
	tunnel   *easyconnect.Tunnel
	once     sync.Once
	errors   chan error
	done     chan struct{}
	wg       sync.WaitGroup
}

func New(t *easyconnect.Tunnel, dns []netip.Addr, hosts ...map[string][]netip.Addr) (*Network, error) {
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
	n.wg.Add(2)
	go func() {
		defer n.wg.Done()
		buf := [][]byte{make([]byte, 65535)}
		sizes := make([]int, 1)
		for {
			_, err := device.Read(buf, sizes, 0)
			if err != nil {
				n.fail(err)
				return
			}
			if err = t.WritePacket(buf[0][:sizes[0]]); err != nil {
				n.fail(err)
				return
			}
		}
	}()
	go func() {
		defer n.wg.Done()
		for {
			p, err := t.ReadPacket()
			if err != nil {
				n.fail(err)
				return
			}
			if _, err = device.Write([][]byte{p}, 0); err != nil {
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
	if (network == "tcp" || network == "tcp4") && n.tunnel.StreamDial != nil {
		conn, err := n.tunnel.StreamDial(ctx, network, address)
		if err == nil {
			return conn, nil
		}
		if !errors.Is(err, easyconnect.ErrStreamUnhandled) {
			return nil, err
		}
	}
	if _, err := netip.ParseAddr(host); err != nil {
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
