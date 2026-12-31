package atrust

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"uneasyconnect/internal/atrustref/internal/zctcpip"
	"uneasyconnect/internal/protocol"
	"uneasyconnect/internal/vpn"
)

func TestVIPChangeOnActiveSocket(t *testing.T) {
	for _, mode := range []string{"socks", "tun"} {
		t.Run(mode, func(t *testing.T) {
			bridge, server, _ := tunFixture(t)
			tunnel := bridge.l3.l3Tunnel
			transport := &protocol.Tunnel{IP: tunnel.localIP, PacketConn: bridge.l3}
			dest := "10.20.0.2:53"
			if mode == "tun" {
				transport.PacketConn = bridge
				alias, err := bridge.Lookup(t.Context(), "api.corp.test")
				if err != nil {
					t.Fatal(err)
				}
				dest = alias.String() + ":443"
			}
			n, err := vpn.New(transport, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer n.Close()
			conn := tunEcho(t, n, "udp", dest)
			defer conn.Close()
			first := <-server.longRequests
			if first.IP.SrcAddr != "192.0.2.8" {
				t.Fatal(first.IP)
			}
			tunnel.connsMu.Lock()
			line := tunnel.conns["g"]
			tunnel.connsMu.Unlock()
			exchange := func() {
				t.Helper()
				conn.SetDeadline(time.Now().Add(2 * time.Second))
				if _, err := conn.Write([]byte("ok")); err != nil {
					t.Fatal(err)
				}
				var reply [2]byte
				if _, err := io.ReadFull(conn, reply[:]); err != nil || string(reply[:]) != "ok" {
					t.Fatal("could not use existing socket", reply, err)
				}
			}
			for _, ip := range []string{"192.0.2.9", "192.0.2.10", "192.0.2.8"} {
				line.handleSecondVipResp(0, []byte(`{"data":{"vip":"`+ip+`"}}`))
				if current, err := bridge.client.IP(); err != nil || current.String() != ip || tunnel.ip.String() != ip {
					t.Fatal(current, tunnel.ip, err)
				}
				exchange()
				select {
				case req := <-server.longRequests:
					if req.IP.SrcAddr != ip || req.IP.SrcPort != first.IP.SrcPort || req.Domain != first.Domain || req.AppID != first.AppID {
						t.Fatal("incorrect authorization after changing VIP", req.IP)
					}
				default:
					t.Fatal("reused a token for the previous VIP")
				}
				line.handleSecondVipResp(1, []byte(`{"vip":"192.0.2.11"}`))
				line.handleSecondVipResp(0, []byte(`{"vip":"0.0.0.0"}`))
				line.handleSecondVipResp(0, []byte(`{"vip6":"2001:db8::2"}`))
				line.handleSecondVipResp(0, []byte(`{"vip":"`+ip+`"}`))
				exchange()
				if len(server.longRequests) != 0 {
					t.Fatal("duplicate or unusable VIP reset the live flow")
				}
			}
		})
	}
}

func TestVIPDelayedAfterReconnect(t *testing.T) {
	for _, mode := range []string{"switch", "reconnect"} {
		t.Run(mode, func(t *testing.T) {
			bridge, _, backup := tunFixture(t)
			tunnel := bridge.l3.l3Tunnel
			tunnel.reconnectInterval = time.Millisecond
			old, err := bridge.l3.getConn("g")
			if err != nil {
				t.Fatal(err)
			}
			// Pause a notification immediately after reportVIP's initial
			// checks. Even a reconnect to the same line can reuse the tracker.
			delayed := old.onVIP
			if mode == "switch" {
				bridge.client.switchLine(bridge.client.route("g"), nodeLine{backup.addr, backup.addr})
			} else {
				tunnel.evictConn("g", old)
			}
			current, err := bridge.l3.getConn("g")
			if err != nil {
				t.Fatal(err)
			}
			if current == old || (current.conntrackMgr == old.conntrackMgr) != (mode == "reconnect") {
				t.Fatal("unexpected connection or tracker after reconnect")
			}
			current.handleSecondVipResp(0, []byte(`{"vip":"192.0.2.9"}`))
			meta, err := buildPacketMeta(tunSYN(443))
			if err != nil {
				t.Fatal(err)
			}
			meta.key = connTrackKey(meta)
			mgr := current.conntrackMgr
			ct := mgr.getOrCreate(meta, "app")
			if ct == nil || ct.authMeta.srcIP.String() != "192.0.2.9" {
				t.Fatal("current VIP was not applied")
			}
			mgr.markAuth(ct.authID, "current", nil)
			bridge.client.SetIPUpdateHandler(func(net.IP) error {
				t.Error("delayed update reached the interface handler")
				return nil
			})
			delayed([]net.IP{net.ParseIP("192.0.2.8")})
			ip, err := bridge.client.IP()
			token, authErr, ok := mgr.authResult(ct)
			if err != nil || ip.String() != "192.0.2.9" || mgr.getByID(ct.authID) != ct || !ok || authErr != nil || token != "current" {
				t.Fatalf("delayed notification changed the VIP or cleared the active flow: %v", ip)
			}
		})
	}
}

func TestVIPSwitchBackDuringHandshake(t *testing.T) {
	bridge, _, backup := tunFixture(t)
	tunnel := bridge.l3.l3Tunnel
	route := bridge.client.route("g")
	dial := tunnel.connect
	var first *conntrackMgr
	tunnel.connect = func(ctx context.Context, line nodeLine, mgr *conntrackMgr) (*l3TunnelConn, error) {
		conn, err := dial(ctx, line, mgr)
		if err == nil && first == nil {
			first = mgr
			// The address matches again when the dial finishes, but the
			// intermediate switch invalidated this handshake's tracker.
			conn.initialVIP = []net.IP{net.ParseIP("192.0.2.99")}
			bridge.client.switchLine(route, nodeLine{backup.addr, backup.addr})
			bridge.client.switchLine(route, line)
		}
		return conn, err
	}
	bridge.client.SetIPUpdateHandler(func(net.IP) error {
		t.Error("discarded handshake reached the interface handler")
		return nil
	})
	conn, err := bridge.l3.getConn("g")
	if err != nil {
		t.Fatal(err)
	}
	if first == nil || conn.conntrackMgr == first || len(tunnel.vipList) == 0 || tunnel.vipList[0].String() != "192.0.2.8" {
		t.Fatal("failed to discard and retry obsolete handshake")
	}
}

func TestVIPChangeInvalidatesPendingFrames(t *testing.T) {
	bridge, _, _ := tunFixture(t)
	tunnel := bridge.l3.l3Tunnel
	active := bridge.client.route("g").active()
	mgr, err := tunnel.getConntrackMgr("g", active)
	if err != nil {
		t.Fatal(err)
	}
	var sent [][]byte
	line := &l3TunnelConn{line: active, conntrackMgr: mgr, writeFrameHook: func(frame []byte) error {
		// The sender puts a single IP packet in each data frame.
		if len(frame) < 8 || frame[0] != l3Version || frame[1] != cmdDataReq {
			t.Fatal("invalid L3 data header")
		}
		offset := 8 + int(frame[2])
		if len(frame) < offset || frame[offset-3] != 1 || int(binary.BigEndian.Uint16(frame[offset-2:])) != len(frame)-offset {
			t.Fatal("invalid L3 data length or packet count")
		}
		sent = append(sent, bytes.Clone(frame[offset:]))
		return nil
	}}
	tunnel.conns["g"] = line
	defer delete(tunnel.conns, "g")
	line.onVIP = func(ips []net.IP) { tunnel.updateVIP("g", line, nil, ips) }
	p := tunSYN(8443)
	original := bytes.Clone(p)
	meta, err := buildPacketMeta(p)
	if err != nil {
		t.Fatal(err)
	}
	meta.key = connTrackKey(meta)
	write := func() *conntrack {
		t.Helper()
		if err := line.WritePacket(meta, "long", p); err != nil {
			t.Fatal(err)
		}
		jobs, _ := mgr.nextAuthBatch(1)
		if len(jobs) != 1 {
			t.Fatal("expected a new authorization")
		}
		return jobs[0].conntrack
	}
	old := write()
	line.handleSecondVipResp(0, []byte(`{"vip":"192.0.2.9"}`))
	next := write()
	stale, _ := json.Marshal(authResponseIP{Data: authResponseIPData{
		ConntrackHash: old.authID, ConnectToken: "old",
		IP: authIP{Atype: authIPType(meta.atype), Protocol: meta.proto, SrcAddr: next.authMeta.srcIP.String(), SrcPort: meta.srcPort, DestAddr: meta.dstIP.String(), DestPort: meta.dstPort},
	}})
	line.handleAuthResp(0, stale)
	if err := line.writeAuthenticatedPacket(old, "old", p); err != nil {
		t.Fatal(err)
	}
	if old.authID == next.authID || len(old.pending) != 0 || len(sent) != 0 {
		t.Fatal("old VIP reused a token or retained a pending frame")
	}
	line.completeAuthentication(next.authID, "new", nil)
	if len(sent) != 1 || !bytes.Equal(original, p) {
		t.Fatal("expected one frame and an unchanged local packet")
	}
	wire := zctcpip.IPv4Packet(sent[0])
	if wire.SourceIP().String() != "192.0.2.9" || zctcpip.Checksum(0, wire[:20]) != [2]byte{} || zctcpip.Checksum(wire.PseudoSum(), wire.Payload()) != [2]byte{} {
		t.Fatal("incorrect source or checksum on wire", wire)
	}
	wire.SetSourceIP(meta.dstIP)
	binary.BigEndian.PutUint16(wire.Payload(), meta.dstPort)
	binary.BigEndian.PutUint16(wire.Payload()[2:], meta.srcPort)
	rewriteIP(wire, tunnel.localIP, false)
	if line.refreshIncomingConntrack(wire) {
		t.Fatal("delivered reply addressed to old VIP")
	}
	rewriteIP(wire, netip.MustParseAddr("192.0.2.9"), false)
	if !line.refreshIncomingConntrack(wire) || !wire.DestinationIP().Equal(meta.srcIP) ||
		zctcpip.Checksum(0, wire[:20]) != [2]byte{} || zctcpip.Checksum(wire.PseudoSum(), wire.Payload()) != [2]byte{} {
		t.Fatal("incorrect local TCP reply", wire)
	}
	mgr.close()
	line.handleSecondVipResp(0, []byte(`{"vip":"192.0.2.8"}`))
	if tunnel.ip.String() != "192.0.2.9" {
		t.Fatal("stale line reverted the VIP")
	}
}

func TestVIPChangeExplicitRebind(t *testing.T) {
	bridge, _, _ := tunFixture(t)
	core := bridge.client
	tunnel := bridge.l3.l3Tunnel
	old, next := net.ParseIP("192.0.2.8"), net.ParseIP("192.0.2.9")
	line, err := bridge.l3.getConn("g")
	if err != nil {
		t.Fatal(err)
	}
	core.SetIPUpdateHandler(func(net.IP) error { return net.ErrClosed })
	line.reportVIP([]net.IP{next})
	if current, _ := core.IP(); !current.Equal(old) || !tunnel.ip.Equal(old) || !tunnel.vipList[0].Equal(old) {
		t.Fatal("partially committed a failed interface rebind")
	}
	core.SetIPUpdateHandler(func(ip net.IP) error {
		if !ip.Equal(next) {
			t.Fatal("wrong requested address")
		}
		ip[0] = 0
		return nil
	})
	line.reportVIP([]net.IP{next})
	if current, _ := core.IP(); !current.Equal(next) || tunnel.localIP.String() != next.String() {
		t.Fatal("did not respect an explicit interface rebind")
	}
}

func TestConcurrentVIPUpdates(t *testing.T) {
	bridge, _, _ := tunFixture(t)
	tunnel := bridge.l3.l3Tunnel
	line, err := bridge.l3.getConn("g")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Go(func() {
			line.reportVIP([]net.IP{net.IPv4(192, 0, 2, byte(i+10))})
			if _, err := tunnel.getConntrackMgr("g", line.line); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	ip, err := bridge.client.IP()
	if err != nil || !ip.Equal(tunnel.ip) || !ip.Equal(tunnel.vipList[0]) {
		t.Fatal(ip, tunnel.ip, tunnel.vipList, err)
	}
	for _, group := range []string{"g", "late"} {
		m, err := tunnel.getConntrackMgr(group, line.line)
		if err != nil || m.wireIP.String() != ip.String() || m.localIP != tunnel.localIP {
			t.Fatal(group, ip, err)
		}
	}
}
