package systemtun

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	"uneasyconnect/internal/protocol"
)

// Forwarder terminates local flows on a single system interface. Each
// connection is selected once and uses its VPN's own stack and assigned IP.
type Forwarder struct {
	ctx    context.Context
	cancel context.CancelFunc
	dial   func(context.Context, string, string) (net.Conn, error)
	stack  *stack.Stack
	link   *channel.Endpoint
	output chan []byte
	slots  chan struct{}
	once   sync.Once
	mu     sync.Mutex
	wg     sync.WaitGroup
}

func NewForwarder(dial func(context.Context, string, string) (net.Conn, error)) (*Forwarder, error) {
	ctx, cancel := context.WithCancel(context.Background())
	f := &Forwarder{ctx: ctx, cancel: cancel, dial: dial, output: make(chan []byte, 256), slots: make(chan struct{}, 4096)}
	f.stack = stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol}})
	f.link = channel.New(512, 1400, "")
	for _, setup := range []func() tcpip.Error{
		func() tcpip.Error { return f.stack.CreateNIC(1, f.link) },
		func() tcpip.Error { return f.stack.SetPromiscuousMode(1, true) },
		func() tcpip.Error { return f.stack.SetSpoofing(1, true) },
	} {
		if err := setup(); err != nil {
			f.Close()
			return nil, errors.New(err.String())
		}
	}
	f.stack.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: 1})
	f.stack.SetTransportProtocolHandler(tcp.ProtocolNumber, tcp.NewForwarder(f.stack, 0, 512, f.tcp).HandlePacket)
	f.stack.SetTransportProtocolHandler(udp.ProtocolNumber, udp.NewForwarder(f.stack, f.udp).HandlePacket)
	f.wg.Go(func() {
		for {
			packet := f.link.ReadContext(ctx)
			if packet == nil {
				return
			}
			b := packet.ToView()
			packet.DecRef()
			data := bytes.Clone(b.AsSlice())
			b.Release()
			select {
			case f.output <- data:
			case <-ctx.Done():
				return
			}
		}
	})
	return f, nil
}

func (f *Forwarder) ReadPacket() ([]byte, error) {
	select {
	case b := <-f.output:
		return b, nil
	case <-f.ctx.Done():
		return nil, io.EOF
	}
}

func (f *Forwarder) WritePacket(packet []byte) error {
	if f.ctx.Err() != nil {
		return net.ErrClosed
	}
	if len(packet) < 20 {
		return nil
	}
	switch packet[9] {
	case 6, 17:
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(bytes.Clone(packet))})
		defer pkt.DecRef()
		f.link.InjectInbound(ipv4.ProtocolNumber, pkt)
	case 1:
		h := int(packet[0]&15) * 4
		if h == 20 && len(packet) >= h+8 && packet[h] == 8 && packet[h+1] == 0 && binary.BigEndian.Uint16(packet[6:])&0x3fff == 0 && f.begin() {
			go f.echo(bytes.Clone(packet))
		}
	}
	return nil
}

func (f *Forwarder) begin() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.ctx.Err() != nil {
		return false
	}
	select {
	case f.slots <- struct{}{}:
		f.wg.Add(1)
		return true
	default:
		return false
	}
}
func (f *Forwarder) end() { <-f.slots; f.wg.Done() }
func (f *Forwarder) connect(network string, id stack.TransportEndpointID) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(f.ctx, 15*time.Second)
	defer cancel()
	ip, ok := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	if !ok || !ip.Is4() || id.LocalPort == 0 {
		return nil, net.InvalidAddrError("invalid TUN destination")
	}
	return f.dial(ctx, network, net.JoinHostPort(ip.String(), strconv.Itoa(int(id.LocalPort))))
}

func (f *Forwarder) tcp(r *tcp.ForwarderRequest) {
	if !f.begin() {
		r.Complete(true)
		return
	}
	defer f.end()
	up, err := f.connect("tcp", r.ID())
	if err != nil {
		r.Complete(true)
		return
	}
	defer up.Close()
	if f.ctx.Err() != nil {
		r.Complete(false)
		return
	}
	var q waiter.Queue
	id, done := r.ID(), make(chan struct{})
	f.wg.Go(func() { f.watchHandshake(id, done) })
	ep, e := r.CreateEndpoint(&q)
	close(done)
	r.Complete(e != nil)
	if e != nil {
		return
	}
	local := gonet.NewTCPConn(&q, ep)
	defer local.Close()
	f.relay(local, up, false)
}

// CreateEndpoint waits for the final ACK. Shutdown can race with endpoint
// registration, so stack.Close alone cannot always abort a half-open flow.
func (f *Forwarder) watchHandshake(id stack.TransportEndpointID, done <-chan struct{}) {
	select {
	case <-done:
		return
	case <-f.ctx.Done():
	case <-time.After(15 * time.Second):
	}
	for {
		ep := f.stack.FindTransportEndpoint(ipv4.ProtocolNumber, tcp.ProtocolNumber, id, 1)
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

func (f *Forwarder) udp(r *udp.ForwarderRequest) {
	// Register synchronously so the next datagram reaches the same endpoint.
	var q waiter.Queue
	ep, e := r.CreateEndpoint(&q)
	if e != nil {
		return
	}
	if !f.begin() {
		ep.Close()
		return
	}
	go func() {
		defer f.end()
		local := gonet.NewUDPConn(&q, ep)
		defer local.Close()
		up, err := f.connect("udp", r.ID())
		if err != nil {
			return
		}
		defer up.Close()
		f.relay(local, up, true)
	}()
}

func (f *Forwarder) relay(a, b net.Conn, datagram bool) {
	done := make(chan error, 2)
	copyTo := func(to, from net.Conn) {
		if datagram {
			buf := make([]byte, protocol.MaxPacketSize)
			for {
				from.SetReadDeadline(time.Now().Add(2 * time.Minute))
				n, err := from.Read(buf)
				if err == nil {
					_, err = to.Write(buf[:n])
				}
				if err != nil {
					done <- err
					return
				}
			}
		}
		_, err := io.Copy(to, from)
		if err == nil {
			if w, ok := to.(interface{ CloseWrite() error }); ok {
				err = w.CloseWrite()
			}
		}
		done <- err
	}
	go copyTo(a, b)
	go copyTo(b, a)
	left := 2
	select {
	case <-f.ctx.Done():
	case err := <-done:
		left--
		if err == nil && !datagram {
			select {
			case <-done:
				return
			case <-f.ctx.Done():
			case <-time.After(30 * time.Second):
			}
		}
	}
	a.Close()
	b.Close()
	for range left {
		<-done
	}
}

// Only return echo replies actually received from the selected VPN. The
// private stack assigns its own ICMP identifier, so restore the local one.
func (f *Forwarder) echo(p []byte) {
	defer f.end()
	ctx, cancel := context.WithTimeout(f.ctx, 4*time.Second)
	defer cancel()
	conn, err := f.dial(ctx, "icmp", netip.AddrFrom4([4]byte(p[16:20])).String()+":0")
	if err != nil {
		return
	}
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write(p[20:]); err != nil {
		return
	}
	reply := make([]byte, len(p)-20)
	n, err := conn.Read(reply)
	if err != nil || n != len(reply) || reply[0] != 0 || !bytes.Equal(reply[6:], p[26:]) {
		return
	}
	src := [4]byte(p[12:16])
	copy(p[12:16], p[16:20])
	copy(p[16:20], src[:])
	p[20] = 0
	p[22] = 0
	p[23] = 0
	binary.BigEndian.PutUint16(p[22:], ^checksum.Checksum(p[20:], 0))
	select {
	case f.output <- p:
	case <-ctx.Done():
	}
}

func (f *Forwarder) Close() error {
	f.once.Do(func() {
		f.mu.Lock()
		f.cancel()
		f.mu.Unlock()
		f.stack.Close()
		f.link.Close()
		f.wg.Wait()
		f.stack.Wait()
	})
	return nil
}
