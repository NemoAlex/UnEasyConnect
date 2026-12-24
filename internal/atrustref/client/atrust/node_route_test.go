package atrust

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

func TestRoutePolicyAndNodeAddresses(t *testing.T) {
	c := NewClient(ClientOptions{})
	defer c.Close()
	c.serverAddress = "vpn.example"
	err := c.parseResource([]byte(`{"data":{"appList":{"data":{"config":{
 "clientAccessConf":{"clientAccessList":["login.example:10443"]},
 "nodeGroupConf":{"majorNodeGroup":{"id":"g"},"nodeGroupList":[{"id":"g",
 "routeStrategy":{"routeMode":"delayWithLoad","algoConfig":{"delayThreshold":22,"enableDnsLB":true},
 "changeCondition":{"delay":321,"detectionInterval":12,"detectionTimes":4,"disableTCPTunnel":true}},
 "addressInfo":[{"type":"wan","address":"{{sdpcHost}}:1441"},{"type":"lan","address":"{{sdpcHost}}"},
 {"type":"wan","address":"[2001:db8::1]:2345"},{"type":"wan","address":"invalid:99999"},{"type":"wan","address":"bad:port"}]
 }]}}}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	g := c.NodeGroups["g"]
	if !slices.Equal(g.WAN, []string{"vpn.example:1441", "[2001:db8::1]:2345"}) || !slices.Equal(g.LAN, []string{"vpn.example:441"}) {
		t.Fatal(g)
	}
	s := g.RouteStrategy
	p := s.ChangeCondition
	if s.RouteMode != "delayWithLoad" || s.AlgoConfig.DelayThreshold != 22 || !s.AlgoConfig.EnableDNSLB || p.Delay != 321 || p.DetectionInterval != 12 || p.DetectionTimes != 4 || !p.DisableTCPTunnel {
		t.Fatal(s)
	}
	defaults := RouteStrategy{}.defaults()
	if addr := nodeAddress("{{sdpcHost}}:1441", "2001:db8::1"); addr != "[2001:db8::1]:1441" {
		t.Fatal(addr)
	}
	if defaults.ChangeCondition.DetectionInterval != 30 || defaults.ChangeCondition.Delay != 200 || defaults.ChangeCondition.DetectionTimes != 3 || defaults.AlgoConfig.DelayThreshold != 100 {
		t.Fatal(defaults)
	}
}

func TestDelayWithLoadOnlyShufflesNearbyHealthyLines(t *testing.T) {
	ms := time.Millisecond
	lines := []measuredLine{{err: errNoLine}, {delay: 115 * ms}, {delay: 40 * ms}, {delay: 15 * ms}, {delay: 116 * ms}}
	policy := RouteStrategy{}.defaults()
	rankMeasurements(lines, policy, func(int, func(int, int)) { t.Fatal("delayFirst shuffled") })
	if lines[0].delay != 15*ms || lines[4].err == nil {
		t.Fatal(lines)
	}
	policy.RouteMode = "delayWithLoad"
	rankMeasurements(lines, policy, func(n int, swap func(int, int)) {
		if n != 3 {
			t.Fatal(n)
		}
		swap(0, n-1)
	})
	if lines[0].delay != 115*ms || lines[3].delay != 116*ms {
		t.Fatal(lines)
	}
}

func TestPingChecksMethodAndFullBody(t *testing.T) {
	const body = "This is the packet return data used by TCP test \n"
	const framed = "\x05\x85" + body
	for _, reply := range []string{
		framed, body,
		"HTTP/1.1 400 Bad Request", "\x05\xd0", "\x05\x85", "Th",
		framed[:len(framed)-1], framed[:len(framed)-1] + "!",
		body[:len(body)-1], body[:len(body)-1] + "!",
	} {
		var out bytes.Buffer
		rw := struct {
			io.Reader
			io.Writer
		}{io.MultiReader(bytes.NewBufferString(reply[:1]), bytes.NewBufferString(reply[1:])), &out}
		if err := tunnelPing(rw); (err == nil) != (reply == framed || reply == body) || out.String() != "\x05\x01\x85" {
			t.Fatal(reply, err, out.Bytes())
		}
	}
}

type routeServer struct {
	stallTCP                                       atomic.Bool
	shortRequests                                  chan tcpTunnelAuthRequest
	longRequests                                   chan authRequestIP
	addr                                           string
	portal, brokenVIP, brokenTCP, deny, brokenPing atomic.Bool
	pings, auth, tcp                               atomic.Int32
}

func routeFixture(t *testing.T) (*Client, *routeServer, *routeServer) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	newServer := func() *routeServer {
		l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: server.TLS.Certificates})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		s := &routeServer{addr: l.Addr().String(), shortRequests: make(chan tcpTunnelAuthRequest, 32), longRequests: make(chan authRequestIP, 32)}
		go func() {
			for {
				conn, err := l.Accept()
				if err != nil {
					return
				}
				go s.serve(conn)
			}
		}()
		return s
	}
	c := NewClient(ClientOptions{UnderlayDialer: &pinTestDialer{}, TLSConfig: &tls.Config{RootCAs: roots}, Session: SessionOptions{SID: "test", SignKey: "00"}})
	t.Cleanup(c.Close)
	return c, newServer(), newServer()
}
func (s *routeServer) serve(conn net.Conn) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(15 * time.Second))
	var hello [3]byte
	if _, err := io.ReadFull(conn, hello[:]); err != nil {
		return
	}
	if hello == [3]byte{5, 1, 0x85} {
		s.pings.Add(1)
		if s.portal.Load() || s.brokenPing.Load() {
			io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\n\r\n")
			return
		}
		io.WriteString(conn, "\x05\x85This is the packet return data used by TCP test \n")
		return
	}
	s.auth.Add(1)
	var header [4]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return
	}
	payload := make([]byte, binary.BigEndian.Uint16(header[2:]))
	if _, err := io.ReadFull(conn, payload); err != nil {
		return
	}
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return
	}
	size := int64(6)
	switch header[3] {
	case 3:
		if _, err := io.ReadFull(conn, header[:1]); err != nil {
			return
		}
		size = int64(header[0]) + 2
	case 4:
		size = 18
	}
	if _, err := io.CopyN(io.Discard, conn, size); err != nil {
		return
	}
	if hello[2] == 0x81 {
		s.tcp.Add(1)
		var req tcpTunnelAuthRequest
		if json.Unmarshal(payload, &req) != nil {
			return
		}
		s.shortRequests <- req
		if s.stallTCP.Load() {
			io.Copy(io.Discard, conn)
			return
		}
	}
	if s.portal.Load() || hello[2] == 0xd0 && s.brokenVIP.Load() || hello[2] == 0x81 && s.brokenTCP.Load() {
		io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\n\r\n")
		return
	}
	auth := []byte(`{"code":0}`)
	if s.deny.Load() {
		auth = []byte(`{"code":7,"message":"denied"}`)
	}
	reply := append([]byte{5, hello[2], 0x53, 0, 0, byte(len(auth))}, auth...)
	reply = append(reply, 5, 0, 0, 1, 192, 0, 2, 8, 0, 0)
	conn.Write(reply)
	if hello[2] == 0x81 {
		io.Copy(conn, conn)
	} else {
		s.serveL3(conn)
	}
}

func TestPortalIsNeverSentSID(t *testing.T) {
	c, portal, ok := routeFixture(t)
	portal.portal.Store(true)
	c.MajorNodeGroup = "test"
	c.NodeGroups = map[string]NodeGroup{"test": {WAN: []string{portal.addr}, LAN: []string{ok.addr}}}
	if err := c.initRoutes(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := c.getIP(t.Context()); err != nil {
		t.Fatal(err)
	}
	if ip, _ := c.IP(); ip.String() != "192.0.2.8" || portal.auth.Load() != 0 || ok.auth.Load() != 1 || ok.pings.Load() != 1 {
		t.Fatal(ip, portal.auth.Load(), ok.auth.Load())
	}
	if _, err := c.chooseLine(t.Context(), []measuredLine{{nodeLine: nodeLine{portal.addr, portal.addr}}}, nil); err == nil {
		t.Fatal("accepted portal")
	}
}

func TestNodeDNSKeepsOriginalIdentity(t *testing.T) {
	c, server, _ := routeFixture(t)
	_, port, _ := net.SplitHostPort(server.addr)
	addr := net.JoinHostPort("example.com", port)
	ctx := t.Context()
	if got := c.expandNode(ctx, addr); len(got) != 1 || got[0].target != addr {
		t.Fatal("proxy must resolve the name")
	}
	c.lookupNodeIPs = func(ctx context.Context, name string) ([]netip.Addr, error) {
		if name != "example.com" {
			t.Error(name)
		}
		return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.2")}, nil
	}
	if got := c.expandNode(ctx, addr); len(got) != 2 || got[1].address != addr || got[1].target != net.JoinHostPort("127.0.0.2", port) {
		t.Fatal(got)
	}
	group := NodeGroup{WAN: []string{addr}}
	group.RouteStrategy.AlgoConfig.EnableDNSLB = true
	got, targets := c.rankLines(ctx, group, 1)
	if len(got) != 1 || got[0].target != server.addr || c.lineTLSConfig(got[0].nodeLine).ServerName != "example.com" || len(targets) != 2 {
		t.Fatal(got, targets)
	}
	if err := c.pingLine(ctx, got[0].nodeLine); err != nil {
		t.Fatal(err)
	}
	r := newNodeRoute(group)
	r.current = nodeLine{addr, targets[1]}
	c.refreshRoute(ctx, r)
	if r.active().target != server.addr || r.active().address != addr {
		t.Fatal("DNS refresh did not move to the new first answer", r.active())
	}
}

func fixedRoute(c *Client, a, b *routeServer) *nodeRoute {
	r := newNodeRoute(NodeGroup{WAN: []string{a.addr}, LAN: []string{b.addr}})
	r.group.RouteStrategy.ChangeCondition.DetectionTimes = 1
	r.group.RouteStrategy.ChangeCondition.Delay = 5000
	r.current = nodeLine{a.addr, a.addr}
	r.ranked = []measuredLine{{nodeLine: r.current}, {nodeLine: nodeLine{b.addr, b.addr}}}
	c.routes = map[string]*nodeRoute{"g": r}
	c.MajorNodeGroup = "g"
	return r
}

type latencyDialer struct {
	pinTestDialer
	target    string
	slowDials atomic.Int32
}

func (d *latencyDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if addr == d.target && d.slowDials.Add(-1) >= 0 {
		select {
		case <-time.After(150 * time.Millisecond):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return d.Dialer.DialContext(ctx, network, addr)
}

func TestFastLANCompetesWithReachableWAN(t *testing.T) {
	c, wan, lan := routeFixture(t)
	d := &latencyDialer{target: wan.addr}
	d.slowDials.Store(3)
	c.underlayDialer = d
	c.NodeGroups = map[string]NodeGroup{"g": {WAN: []string{wan.addr}, LAN: []string{lan.addr}}}
	if err := c.initRoutes(t.Context()); err != nil {
		t.Fatal(err)
	}
	if c.MajorNodeGroup != "g" || c.route("g").active().target != lan.addr || lan.pings.Load() != 1 || wan.pings.Load() != 0 {
		t.Fatal("fast LAN not selected")
	}
}

func TestLatencySpikeRecoversBeforeSwitch(t *testing.T) {
	c, a, b := routeFixture(t)
	r := fixedRoute(c, a, b)
	r.group.RouteStrategy.ChangeCondition.Delay = 100
	d := &latencyDialer{target: a.addr}
	c.underlayDialer = d
	d.slowDials.Store(1)
	c.refreshRoute(t.Context(), r)
	if r.active().target != a.addr || a.pings.Load() != 2 || b.pings.Load() != 0 {
		t.Fatal("changed after a transient delay")
	}
	// A slow real handshake triggers a check well before the next interval.
	d.slowDials.Store(6)
	c.monitorRoutes(time.Hour)
	if err := c.getIP(t.Context()); err != nil {
		t.Fatal(err)
	}
	waitForRoute(t, r, b.addr)
	if b.pings.Load() != 1 || a.pings.Load() != 4 {
		t.Fatal("did not confirm high latency before switching")
	}
}

func waitForRoute(t *testing.T, r *nodeRoute, target string) {
	t.Helper()
	deadline := time.Now().Add(4 * time.Second)
	for r.active().target != target && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if r.active().target != target {
		t.Fatal("route not updated", r.active(), target)
	}
}

func TestVIPAndTCPFailoverButNoRetryOnDenial(t *testing.T) {
	for _, tcp := range []bool{false, true} {
		for _, deny := range []bool{false, true} {
			c, a, b := routeFixture(t)
			if err := c.parseResource([]byte(`{"data":{"appList":{"data":{"appInfo":[{"apps":[{"id":"app","nodeGroupId":"g","accessModel":"L3VPN","addressList":[{"host":"198.51.100.5","port":"443","protocol":"tcp"}]}]}]}}}}`)); err != nil {
				t.Fatal(err)
			}
			r := fixedRoute(c, a, b)
			a.deny.Store(deny)
			a.brokenTCP.Store(!deny)
			a.brokenVIP.Store(!deny)
			var err error
			if tcp {
				var conn net.Conn
				conn, err = c.DialTCP(t.Context(), &net.TCPAddr{IP: net.ParseIP("198.51.100.5"), Port: 443})
				if err == nil {
					conn.SetDeadline(time.Now().Add(time.Second))
					if _, err = conn.Write([]byte("echo")); err != nil {
						t.Fatal(err)
					}
					var buf [4]byte
					if _, err = io.ReadFull(conn, buf[:]); err != nil || string(buf[:]) != "echo" {
						t.Fatal(err)
					}
					conn.Close()
				}
			} else {
				err = c.getIP(t.Context())
			}
			if deny {
				if err == nil || r.active().target != a.addr || b.auth.Load() != 0 || b.pings.Load() != 0 {
					t.Fatal("retried a denial", tcp, err)
				}
			} else if err != nil || r.active().target != b.addr || b.pings.Load() != 1 || b.auth.Load() != 1 {
				t.Fatal("missing failover", tcp, err)
			}
		}
	}
}

func TestMonitorConfirmsFailuresAndStops(t *testing.T) {
	c, a, b := routeFixture(t)
	r := fixedRoute(c, a, b)
	a.brokenPing.Store(true)
	b.brokenPing.Store(true)
	c.refreshRoute(t.Context(), r)
	if r.active().target != a.addr || a.pings.Load() != 2 || b.pings.Load() != 1 {
		t.Fatal("all failed", r.active(), a.pings.Load(), b.pings.Load())
	}
	b.brokenPing.Store(false)
	c.monitorRoutes(20 * time.Millisecond)
	waitForRoute(t, r, b.addr)
	if a.pings.Load() < 4 {
		t.Fatal("no periodic failover")
	}
	c.Close()
}

func TestL3SwitchWhileDialInFlight(t *testing.T) {
	c, a, b := routeFixture(t)
	r := fixedRoute(c, a, b)
	c.setIP(net.ParseIP("192.0.2.8"))
	l, err := NewL3Tunnel(c)
	if err != nil {
		t.Fatal(err)
	}
	c.l3Tunnel = l
	dial := l.connect
	l.connect = func(ctx context.Context, line nodeLine, m *conntrackMgr) (*l3TunnelConn, error) {
		if line.target == a.addr {
			c.switchLine(r, nodeLine{b.addr, b.addr})
		}
		return dial(ctx, line, m)
	}
	writer := &L3Conn{l3Tunnel: l, closeCh: make(chan struct{})}
	conn, err := writer.getConn("g")
	if err != nil || conn.line.target != b.addr || a.auth.Load() != 1 || b.auth.Load() != 1 {
		t.Fatal("accepted a stale dial", err)
	}
}

func TestL3RechecksRouteAndIsolatesConnectionTokens(t *testing.T) {
	c, a, b := routeFixture(t)
	r := fixedRoute(c, a, b)
	a.brokenVIP.Store(true)
	c.setIP(net.ParseIP("192.0.2.8"))
	l, err := NewL3Tunnel(c)
	if err != nil {
		t.Fatal(err)
	}
	c.l3Tunnel = l
	mgr, _ := l.getConntrackMgr("g", r.active())
	conn, err := l.connectConn("g")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if conn.line.target != b.addr || conn.conntrackMgr == mgr || b.auth.Load() != 1 {
		t.Fatal("incorrect L3 fallback")
	}
	l.conns["g"] = conn
	c.switchLine(r, nodeLine{a.addr, a.addr})
	select {
	case <-conn.closeCh:
	default:
		t.Fatal("old L3 still active")
	}
	if len(l.conns) != 0 || len(l.conntrackMgrs) != 0 {
		t.Fatal("stale connection or tokens still cached")
	}
}

func TestSwitchRetainsShortTunnelsOnlyWhenRequested(t *testing.T) {
	for _, keep := range []bool{false, true} {
		c := NewClient(ClientOptions{})
		defer c.Close()
		r := newNodeRoute(NodeGroup{})
		r.group.RouteStrategy.ChangeCondition.DisableTCPTunnel = keep
		r.current = nodeLine{"a:441", "a:441"}
		local, peer := net.Pipe()
		defer peer.Close()
		conn := &tcpTunnelConn{tlsConn: local}
		defer conn.Close()
		if err := r.track(r.current, conn); err != nil {
			t.Fatal(err)
		}
		c.routes = map[string]*nodeRoute{"g": r}
		c.monitorRoutes(time.Hour)
		c.switchLine(r, nodeLine{"b:441", "b:441"})
		peer.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
		_, err := peer.Read(make([]byte, 1))
		if errors.Is(err, io.EOF) == keep {
			t.Fatal(keep, err)
		}
		c.Close()
		peer.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := peer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatal("stream not closed on shutdown", err)
		}
	}
}
