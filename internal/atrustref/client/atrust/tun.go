package atrust

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"

	"uneasyconnect/internal/atrustref/client"
	"uneasyconnect/internal/atrustref/internal/zctcpip"
)

// TUNConn owns one system interface's userspace TCP stack. The SOCKS path
// already has streams, so it continues to use DialTCP and L3Conn directly.
type TUNConn struct {
	client    *Client
	l3        *L3Conn
	ctx       context.Context
	cancel    context.CancelFunc
	stop      func() bool
	stack     *stack.Stack
	link      *channel.Endpoint
	wake      chan struct{}
	domains   *tunDomains
	fragments fragments

	mu        sync.Mutex
	closed    bool
	closeOnce sync.Once
	wg        sync.WaitGroup
}

func (c *Client) NewTUNConn(parent context.Context, packet io.ReadWriteCloser, options TUNOptions) (*TUNConn, error) {
	l3, ok := packet.(*L3Conn)
	if !ok || l3.l3Tunnel.client != c {
		return nil, errors.New("aTrust TUN requires its own L3 connection")
	}
	ctx, cancel := context.WithCancel(parent)
	b := &TUNConn{client: c, l3: l3, ctx: ctx, cancel: cancel, wake: make(chan struct{}, 1), domains: newTUNDomains(options, c.domainResources)}
	b.stack = stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol}})
	b.link = channel.New(512, 1400, "")
	b.link.AddNotify(b)
	const nic = 1
	for _, setup := range []func() tcpip.Error{
		func() tcpip.Error { return b.stack.CreateNIC(nic, b.link) },
		func() tcpip.Error { return b.stack.SetPromiscuousMode(nic, true) },
		func() tcpip.Error { return b.stack.SetSpoofing(nic, true) },
	} {
		if err := setup(); err != nil {
			cancel()
			b.stack.Destroy()
			b.link.Close()
			return nil, errors.New("aTrust TUN: " + err.String())
		}
	}
	b.stack.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: nic})
	forwarder := tcp.NewForwarder(b.stack, 0, 256, b.forward)
	b.stack.SetTransportProtocolHandler(tcp.ProtocolNumber, forwarder.HandlePacket)
	b.stop = context.AfterFunc(c.lifecycleCtx, cancel)
	context.AfterFunc(ctx, func() { _ = b.Close() })
	return b, nil
}

// WriteNotify never blocks a stack worker. Read selects fairly between the
// two packet queues and re-arms the signal if more TCP packets remain.
func (b *TUNConn) WriteNotify() {
	select {
	case b.wake <- struct{}{}:
	default:
	}
}

func (b *TUNConn) Read(p []byte) (int, error) {
	t := b.l3.l3Tunnel
	for {
		if b.ctx.Err() != nil {
			return 0, net.ErrClosed
		}
		select {
		case <-b.ctx.Done():
			return 0, net.ErrClosed
		case <-t.closeCh:
			return 0, io.EOF
		case data := <-t.dataChan:
			if len(data) > len(p) {
				return 0, io.ErrShortBuffer
			}
			return copy(p, data), nil
		case <-b.wake:
			pkt := b.link.Read()
			if pkt == nil {
				continue
			}
			if b.link.NumQueued() > 0 {
				b.WriteNotify()
			}
			v := pkt.ToView()
			pkt.DecRef()
			defer v.Release()
			if v.Size() > len(p) {
				return 0, io.ErrShortBuffer
			}
			return copy(p, v.AsSlice()), nil
		}
	}
}

func (b *TUNConn) Write(p []byte) (int, error) {
	if b.ctx.Err() != nil {
		return 0, net.ErrClosed
	}
	packet := b.fragments.assemble(p)
	if !validTransportPacket(packet) {
		return len(p), nil
	}
	if err := b.routePacket(packet); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (b *TUNConn) routePacket(packet zctcpip.IPv4Packet) error {
	dest := netip.AddrFrom4([4]byte(packet[16:20]))
	protocol := packet.Protocol()
	port := int(binary.BigEndian.Uint16(packet.Payload()[2:]))
	alias, isAlias := b.domains.target(dest)
	if isAlias {
		if alias.name == "" || (protocol == zctcpip.ICMP && packet.Payload()[0] != zctcpip.ICMPTypePingRequest) {
			return nil
		}
		return b.l3.routeAlias(packet, alias, dest, b)
	}
	if protocol == zctcpip.TCP {
		addr := net.TCPAddr{IP: packet.DestinationIP(), Port: port}
		if rule, ok := matchTCPIPResource(b.client.resourceIndex, &addr); ok {
			if rule.AppID == "" || b.client.Excluded(rule.AppID, "", dest, "tcp", port) {
				return nil
			}
			return b.injectTCP(packet)
		}
	}
	_, err := b.l3.Write(packet)
	return err
}

func (c *L3Conn) routeAlias(packet zctcpip.IPv4Packet, alias tunTarget, dest netip.Addr, bridge *TUNConn) error {
	proto := protoName(int(packet.Protocol()))
	port := int(binary.BigEndian.Uint16(packet.Payload()[2:]))
	var rule client.DomainResource
	if bridge != nil {
		alias, rule = bridge.domains.service(alias, proto, port)
	} else {
		// SOCKS already resolved this individual service in ProxyTarget.
		rule, _ = c.proxy.rules.Select(alias.name, proto, port)
	}
	if rule.AppID == "" || c.l3Tunnel.client.Excluded(rule.AppID, alias.name, alias.real, proto, port) {
		return nil
	}
	if proto == "tcp" && !rule.EnableTCPPrefL3 {
		if bridge == nil {
			return nil
		}
		return bridge.injectTCP(packet)
	}
	if !alias.real.Is4() {
		return nil
	}
	translated := bytes.Clone(packet)
	rewriteIP(translated, alias.real, false)
	return c.writeDomainPacket(translated, rule.AppID, rule.NodeGroupID, alias.name, dest)
}

func (b *TUNConn) injectTCP(packet []byte) error {
	// The interface reuses its read buffer as soon as Write returns.
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return net.ErrClosed
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(bytes.Clone(packet))})
	defer pkt.DecRef()
	b.link.InjectInbound(ipv4.ProtocolNumber, pkt)
	return nil
}

func (b *TUNConn) forward(req *tcp.ForwarderRequest) {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		req.Complete(false)
		return
	}
	b.wg.Add(1)
	b.mu.Unlock()
	defer b.wg.Done()
	id := req.ID()
	ip, valid := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	ctx, addr, ok := b.shortTarget(ip, int(id.LocalPort))
	if !valid || !ok || b.ctx.Err() != nil {
		req.Complete(true)
		return
	}

	// Fail just this SYN on a gateway denial. Don't acknowledge the local
	// connection until the authorized upstream has accepted the destination.
	dialCtx, cancel := context.WithTimeout(ctx, tcpTunnelHandshakeTimeout)
	upstream, err := b.client.DialTCP(dialCtx, addr)
	cancel()
	if err != nil || upstream == nil {
		req.Complete(true)
		return
	}
	defer upstream.Close()
	if b.ctx.Err() != nil {
		req.Complete(false)
		return
	}
	var queue waiter.Queue
	handshakeDone := make(chan struct{})
	var lineClosed <-chan struct{}
	if stream, ok := upstream.(*tcpTunnelConn); ok {
		lineClosed = stream.closed
	}
	b.wg.Go(func() { b.watchHandshake(id, handshakeDone, lineClosed) })
	ep, e := req.CreateEndpoint(&queue)
	close(handshakeDone)
	req.Complete(e != nil)
	if e != nil {
		return
	}
	local := gonet.NewTCPConn(&queue, ep)
	defer local.Close()
	relayTUN(b.ctx, local, upstream)
}

// CreateEndpoint waits for the final local ACK. The node can switch or the
// session can close between dialing the upstream and registering the endpoint.
func (b *TUNConn) watchHandshake(id stack.TransportEndpointID, done, lineClosed <-chan struct{}) {
	timer := time.NewTimer(tcpTunnelHandshakeTimeout)
	defer timer.Stop()
	select {
	case <-done:
		return
	case <-b.ctx.Done():
	case <-lineClosed:
	case <-timer.C:
	}
	for {
		ep := b.stack.FindTransportEndpoint(ipv4.ProtocolNumber, tcp.ProtocolNumber, id, 1)
		select {
		case <-done:
			return
		default:
		}
		if ep != nil {
			ep.Abort()
			return
		}
		select {
		case <-done:
			return
		case <-time.After(time.Millisecond):
		}
	}
}

// FIN in one direction still allows a final response in the other. A failed
// copy, cancellation or a stalled half-close must release both endpoints.
func relayTUN(ctx context.Context, a, b net.Conn) {
	done := make(chan error, 2)
	transfer := func(dst, src net.Conn) {
		_, err := io.Copy(dst, src)
		if err == nil {
			if w, ok := dst.(interface{ CloseWrite() error }); ok {
				err = w.CloseWrite()
			}
		}
		done <- err
	}
	go transfer(a, b)
	go transfer(b, a)
	remaining := 2
	select {
	case <-ctx.Done():
	case err := <-done:
		remaining--
		if err == nil {
			timer := time.NewTimer(30 * time.Second)
			defer timer.Stop()
			select {
			case <-ctx.Done():
			case <-timer.C:
			case <-done:
				return
			}
		}
	}
	_ = a.Close()
	_ = b.Close()
	for range remaining {
		<-done
	}
}

func (b *TUNConn) Close() error {
	b.closeOnce.Do(func() {
		b.cancel()
		b.stop()
		b.mu.Lock()
		b.closed = true
		b.mu.Unlock()
		_ = b.l3.Close()
		// A blocked L3 write owns the system TUN writer. Interrupt the TLS
		// socket before the device waits for its packet pumps to exit.
		b.l3.l3Tunnel.Close()
		b.stack.Close()
		b.wg.Wait()
		b.link.Close()
		b.stack.Wait()
	})
	return nil
}
