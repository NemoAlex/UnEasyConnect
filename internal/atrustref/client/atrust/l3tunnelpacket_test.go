package atrust

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"uneasyconnect/internal/atrustref/client"
	"uneasyconnect/internal/atrustref/internal/ipresource"
	"uneasyconnect/internal/atrustref/internal/zctcpip"
)

func TestL3TCPAliasReplyAndExpiry(t *testing.T) {
	m := newConntrackMgr()
	now := time.Now()
	m.now = func() time.Time { return now }
	c := &l3TunnelConn{conntrackMgr: m}
	p := tunSYN(8443)
	meta, err := buildPacketMeta(p)
	if err != nil {
		t.Fatal(err)
	}
	meta.key = connTrackKey(meta)
	direct := m.getOrCreate(meta, "direct")
	meta.alias = netip.MustParseAddr("198.18.1.5")
	meta.domain = "app.test"
	domain := m.getOrCreate(meta, "domain")
	if domain == nil || direct == nil || direct.key == domain.key {
		t.Fatal("flow collision")
	}
	if m.getOrCreate(meta, "other") != nil {
		t.Fatal("reused another app's authorization")
	}
	reply := tunSYN(8443)
	reply.SetSourceIP(meta.dstIP)
	reply.SetDestinationIP(meta.srcIP)
	binary.BigEndian.PutUint16(reply.Payload(), meta.dstPort)
	reply.Payload()[13] = byte(zctcpip.TCPSyn | zctcpip.TCPAck)
	reply.ResetChecksum()
	rewriteFlow(reply, netip.Addr{}, true, domain.authMeta.srcPort)
	c.refreshIncomingConntrack(reply)
	if reply.SourceIP().String() != meta.alias.String() || binary.BigEndian.Uint16(reply.Payload()[2:]) != meta.srcPort ||
		zctcpip.Checksum(0, reply[:20]) != [2]byte{} || zctcpip.Checksum(reply.PseudoSum(), reply.Payload()) != [2]byte{} {
		t.Fatal("invalid restored TCP reply", reply)
	}
	now = now.Add(24 * time.Hour)
	m.removeExpired()
	if len(m.byKey) != 0 || len(m.byOrigin) != 0 || len(m.byID) != 0 {
		t.Fatal("stale alias mapping after expiry")
	}
	if ct := m.getOrCreate(meta, "domain"); ct == nil || ct.authMeta.srcPort != meta.srcPort {
		t.Fatal("original source port not reusable")
	}
}

func TestL3CloseInterruptsPendingWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		core := NewClient(ClientOptions{})
		defer core.Close()
		core.setIP(net.IPv4(10, 8, 0, 2))
		core.routes = map[string]*nodeRoute{"group": newNodeRoute(NodeGroup{})}
		core.routes["group"].current = nodeLine{"node.invalid:441", "node.invalid:441"}
		dst := net.IPv4(10, 1, 0, 42)
		core.ipResources = []client.IPResource{{
			IPMin: dst, IPMax: dst, NodeGroupID: "group", AppID: "app",
			Protocol: "udp", PortMin: 53, PortMax: 53,
		}}
		tunnel, err := NewL3Tunnel(core)
		if err != nil {
			t.Fatal(err)
		}
		core.l3Tunnel = tunnel
		tunnel.reconnectInterval = 50 * time.Millisecond
		var attempts atomic.Int32
		tunnel.connect = func(context.Context, nodeLine, *conntrackMgr) (*l3TunnelConn, error) {
			attempts.Add(1)
			return nil, lineFailure(errors.New("node offline"))
		}
		packet := make([]byte, 28)
		packet[0], packet[9] = 0x45, byte(zctcpip.UDP)
		binary.BigEndian.PutUint16(packet[2:], uint16(len(packet)))
		copy(packet[16:20], dst.To4())
		binary.BigEndian.PutUint16(packet[22:], 53)
		binary.BigEndian.PutUint16(packet[24:], 8)

		// Both writers use the same node. Closing one must unblock its write
		// before core.Close, without canceling the other writer's retry.
		startWrite := func() (func() error, <-chan error) {
			conn, err := core.NewL3Conn()
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { _, err := conn.Write(packet); done <- err }()
			synctest.Wait()
			return conn.Close, done
		}
		closeFirst, first := startWrite()
		closeSecond, second := startWrite()
		defer closeSecond()
		if got := attempts.Load(); got != 1 {
			t.Fatalf("got %d initial dials, want one", got)
		}
		closeFirst()
		synctest.Wait()
		select {
		case err := <-first:
			if !errors.Is(err, net.ErrClosed) {
				t.Fatalf("interrupted write returned %v", err)
			}
		default:
			t.Fatal("writer still waiting for node after connection close")
		}
		time.Sleep(tunnel.reconnectInterval)
		synctest.Wait()
		if got := attempts.Load(); got != 2 {
			t.Fatalf("got %d dials, want one retry", got)
		}
		select {
		case err := <-second:
			t.Fatalf("second writer stopped prematurely: %v", err)
		default:
		}
		core.Close()
		if err := <-second; !errors.Is(err, net.ErrClosed) {
			t.Fatalf("tunnel shutdown returned %v", err)
		}
	})
}

func TestOfflineGroupDoesNotBlockOtherTraffic(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		core := NewClient(ClientOptions{})
		defer core.Close()
		core.setIP(net.IPv4(10, 8, 0, 2))
		core.routes = make(map[string]*nodeRoute)
		for _, id := range []string{"offline", "other"} {
			core.routes[id] = newNodeRoute(NodeGroup{})
			core.routes[id].current = nodeLine{id, id}
		}
		tunnel, err := NewL3Tunnel(core)
		if err != nil {
			t.Fatal(err)
		}
		core.l3Tunnel = tunnel
		denied := errors.New("denied")
		var attempts atomic.Int32
		tunnel.connect = func(_ context.Context, line nodeLine, _ *conntrackMgr) (*l3TunnelConn, error) {
			if line.target == "other" {
				return nil, denied
			}
			attempts.Add(1)
			return nil, lineFailure(errors.New("offline"))
		}
		conn := &L3Conn{l3Tunnel: tunnel, closeCh: make(chan struct{})}
		packet := make(zctcpip.IPv4Packet, 28)
		packet[0], packet[9] = 0x45, byte(zctcpip.UDP)
		binary.BigEndian.PutUint16(packet[2:], uint16(len(packet)))
		start := time.Now()
		for range 3 {
			if err := conn.writePacket(packet, "app", "offline"); err != nil {
				t.Fatal(err)
			}
		}
		if time.Since(start) != packetConnectWait || attempts.Load() != 1 {
			t.Fatal("wait budget was reset per packet")
		}
		if err := conn.writePacket(packet, "app", "other"); !errors.Is(err, denied) {
			t.Fatal("other group was unavailable", err)
		}
		time.Sleep(defaultReconnectInterval)
		synctest.Wait()
		if attempts.Load() != 2 {
			t.Fatal("offline group did not keep reconnecting")
		}
	})
}

func TestL3WriteDropsUnmatchedPackets(t *testing.T) {
	tunnel := &L3Tunnel{resourceIndex: ipresource.New(nil)}
	packet := make(zctcpip.IPv4Packet, 40)
	packet[0] = 0x45
	binary.BigEndian.PutUint16(packet[2:], 40)

	copy(packet[16:20], net.IPv4(172, 16, 0, 35).To4())
	binary.BigEndian.PutUint16(packet[22:24], 80)
	misses := 0
	tunnel.reportMiss = sync.OnceFunc(func() { misses++ })
	conn, err := tunnel.NewL3Conn()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for _, proto := range []byte{byte(zctcpip.TCP), byte(zctcpip.UDP), byte(zctcpip.ICMP), 99} {
		packet[9] = proto
		if n, err := conn.Write(packet); err != nil || n != len(packet) {
			t.Fatalf("protocol %d: wrote %d, err %v", proto, n, err)
		}
	}
	if misses != 1 {
		t.Fatalf("reported %d misses", misses)
	}
	conn.Close()
	if _, err := conn.Write(packet); err != net.ErrClosed {
		t.Fatalf("closed write: %v", err)
	}
}

func TestIsAuthTimeoutErr(t *testing.T) {
	err := fmt.Errorf("%w for 4:<client-ip>:<client-port>-<dns-server>:53", errL3TunnelAuthTimeout)
	if !isAuthTimeoutErr(err) {
		t.Fatal("expected wrapped l3 tunnel auth timeout to be recognized")
	}

	if isAuthTimeoutErr(nil) {
		t.Fatal("nil error must not be treated as auth timeout")
	}

	if isAuthTimeoutErr(fmt.Errorf("l3-tunnel auth timeout for unrelated text")) {
		t.Fatal("plain text error must not be treated as auth timeout")
	}
}
