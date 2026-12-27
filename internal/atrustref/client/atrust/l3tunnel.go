package atrust

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"uneasyconnect/internal/atrustref/client"
	"uneasyconnect/internal/atrustref/internal/ipresource"
	"uneasyconnect/internal/atrustref/log"
)

type L3Tunnel struct {
	client *Client

	// The SOCKS netstack and system TUN both keep their original address.
	// Only the gateway-facing address can change during this session.
	localIP netip.Addr
	ip      net.IP

	resourceIndex *ipresource.Index
	reportMiss    func()

	conns             map[string]*l3TunnelConn
	connsMu           sync.Mutex
	connecting        map[string]*l3TunnelConnectCall
	conntrackMgrs     map[string]*conntrackMgr
	connect           func(context.Context, nodeLine, *conntrackMgr) (*l3TunnelConn, error)
	reconnectInterval time.Duration

	vipMu   sync.Mutex
	vipList []net.IP

	dataChan  chan []byte
	closeCh   chan struct{}
	closeOnce sync.Once
}

type l3TunnelConnectCall struct {
	done      chan struct{}
	waitUntil time.Time
	conn      *l3TunnelConn
	err       error
}

const (
	defaultReconnectInterval = 5 * time.Second
	packetConnectWait        = 2 * time.Second
)

var errL3Connecting = errors.New("l3-tunnel connecting")

func newL3ConnectCall() *l3TunnelConnectCall {
	return &l3TunnelConnectCall{done: make(chan struct{}), waitUntil: time.Now().Add(packetConnectWait)}
}

func NewL3Tunnel(aTrustClient *Client) (*L3Tunnel, error) {
	t := &L3Tunnel{
		client:            aTrustClient,
		conns:             make(map[string]*l3TunnelConn),
		connecting:        make(map[string]*l3TunnelConnectCall),
		conntrackMgrs:     make(map[string]*conntrackMgr),
		reconnectInterval: defaultReconnectInterval,
		dataChan:          make(chan []byte, 4096),
		closeCh:           make(chan struct{}),
	}
	t.connect = func(ctx context.Context, line nodeLine, conntrackMgr *conntrackMgr) (*l3TunnelConn, error) {
		info := clientInfo{
			session:      aTrustClient.tunnelSession,
			deviceID:     aTrustClient.DeviceID,
			connectionID: aTrustClient.ConnectionID,
			username:     aTrustClient.Username,
		}
		conn, err := aTrustClient.dialNode(ctx, line)
		if err != nil {
			return nil, err
		}
		return newL3TunnelConn(ctx, conn, line, info, conntrackMgr)
	}

	ipResources, err := aTrustClient.IPResources()
	if ipResources == nil {
		ipResources = []client.IPResource{}
	}
	t.resourceIndex = ipresource.New(ipResources)

	ip, err := aTrustClient.IP()
	if err != nil {
		return nil, fmt.Errorf("failed to get client IP: %v", err)
	}
	if len(ip) != net.IPv4len {
		return nil, errors.New("invalid client IPv4 address")
	}
	t.localIP = netip.AddrFrom4([4]byte(ip))
	t.ip = ip

	return t, nil
}

// Called with connsMu held. A switch away and back can leave the same
// address active but invalidate the tracker used during authentication.
func (t *L3Tunnel) currentLineLocked(group string, conn *l3TunnelConn) bool {
	route := t.client.route(group)
	return t.conntrackMgrs[group] == conn.conntrackMgr && (route == nil || route.active() == conn.line)
}

func (t *L3Tunnel) updateVIP(group string, source *l3TunnelConn, handshake *l3TunnelConnectCall, ips []net.IP) {
	updated := make([]net.IP, 0, len(ips))
	var ipv4 net.IP
	for _, ip := range ips {
		if ip == nil {
			continue
		}
		copyOfIP := append(net.IP(nil), ip...)
		updated = append(updated, copyOfIP)
		if ipv4 == nil && ip.To4() != nil {
			ipv4 = append(net.IP(nil), ip.To4()...)
		}
	}
	if !ipv4.IsGlobalUnicast() {
		return
	}
	// Reconnecting to the same line reuses its tracker. Only the exact
	// connection (or the dial still waiting to publish it) owns the event.
	current := func() bool {
		select {
		case <-t.closeCh:
			return false
		case <-source.closeCh:
			return false
		default:
		}
		if handshake != nil {
			return t.connecting[group] == handshake && t.currentLineLocked(group, source)
		}
		return t.conns[group] == source && t.currentLineLocked(group, source)
	}
	t.vipMu.Lock()
	defer t.vipMu.Unlock()
	t.connsMu.Lock()
	if !current() {
		t.connsMu.Unlock()
		return
	}
	if t.ip.Equal(ipv4) {
		t.vipList = updated
		t.connsMu.Unlock()
		return
	}
	// Do not call an external interface handler with connsMu held. Check
	// ownership again under the same lock as eviction and the VIP commit.
	t.connsMu.Unlock()
	rebound, err := t.client.applyIPUpdate(ipv4)
	if err != nil {
		log.Printf("Failed to apply updated l3-tunnel virtual IP: %v", err)
		return
	}
	t.connsMu.Lock()
	if !current() {
		t.connsMu.Unlock()
		return
	}
	t.ip = ipv4
	wireIP := netip.AddrFrom4([4]byte(ipv4))
	if rebound {
		t.localIP = wireIP
	}
	for _, mgr := range t.conntrackMgrs {
		mgr.updateVIP(t.localIP, wireIP)
	}
	t.client.setIP(ipv4)
	t.vipList = updated
	t.connsMu.Unlock()
	if t.client.underlayDialer != nil {
		t.client.underlayDialer.ExcludeIP(wireIP.AsSlice())
	}
	log.Printf("Updated l3-tunnel virtual IP")
}

func (t *L3Tunnel) Close() {
	t.closeOnce.Do(func() {
		if t.closeCh != nil {
			close(t.closeCh)
		}
		t.connsMu.Lock()
		conns := make([]*l3TunnelConn, 0, len(t.conns))
		for _, conn := range t.conns {
			conns = append(conns, conn)
		}
		conntrackMgrs := make([]*conntrackMgr, 0, len(t.conntrackMgrs))
		for _, conntrackMgr := range t.conntrackMgrs {
			conntrackMgrs = append(conntrackMgrs, conntrackMgr)
		}
		t.conns = make(map[string]*l3TunnelConn)
		t.conntrackMgrs = make(map[string]*conntrackMgr)
		t.connsMu.Unlock()

		for _, conn := range conns {
			_ = conn.Close()
		}
		for _, conntrackMgr := range conntrackMgrs {
			conntrackMgr.close()
		}
	})
}

func (c *L3Conn) getConn(nodeGroupID string) (*l3TunnelConn, error) {
	t := c.l3Tunnel
	t.connsMu.Lock()
	if conn := t.conns[nodeGroupID]; conn != nil {
		t.connsMu.Unlock()
		return conn, nil
	}
	if call := t.connecting[nodeGroupID]; call != nil {
		t.connsMu.Unlock()
		return c.waitConnectCall(call)
	}
	call := newL3ConnectCall()
	if t.connecting == nil {
		t.connecting = make(map[string]*l3TunnelConnectCall)
	}
	t.connecting[nodeGroupID] = call
	t.connsMu.Unlock()
	go t.connectWithRetry(nodeGroupID, call, true)
	return c.waitConnectCall(call)
}

// A packet writer must be able to leave a shared dial before the session
// shuts down the tunnel. Network and TUN cleanup both wait for the writer.
func (c *L3Conn) waitConnectCall(call *l3TunnelConnectCall) (*l3TunnelConn, error) {
	// An offline group must not hold the single TUN writer indefinitely.
	// Share one initial wait budget between packets while recovery continues.
	remaining := time.Until(call.waitUntil)
	if remaining <= 0 {
		return nil, errL3Connecting
	}
	timer := time.NewTimer(remaining)
	defer timer.Stop()
	select {
	case <-call.done:
		return call.conn, call.err
	case <-timer.C:
		return nil, errL3Connecting
	case <-c.closeCh:
		return nil, net.ErrClosed
	case <-c.l3Tunnel.closeCh:
		return nil, net.ErrClosed
	}
}

func (t *L3Tunnel) connectConn(nodeGroupID string) (*l3TunnelConn, error) {
	return withNode(t.client.lifecycleCtx, t.client, nodeGroupID, func(line nodeLine) (*l3TunnelConn, error) {
		ctx, cancel := context.WithTimeout(t.client.lifecycleCtx, 10*time.Second)
		defer cancel()
		mgr, err := t.getConntrackMgr(nodeGroupID, line)
		if err != nil {
			return nil, err
		}
		return t.connect(ctx, line, mgr)
	})
}

func (t *L3Tunnel) getConntrackMgr(nodeGroupID string, line nodeLine) (*conntrackMgr, error) {
	t.connsMu.Lock()
	defer t.connsMu.Unlock()
	select {
	case <-t.closeCh:
		return nil, net.ErrClosed
	default:
	}
	if t.conntrackMgrs == nil {
		t.conntrackMgrs = make(map[string]*conntrackMgr)
	}
	if manager := t.conntrackMgrs[nodeGroupID]; manager != nil {
		if manager.line == line {
			return manager, nil
		}
		// Access tokens and pending packets belong to the old gateway.
		manager.close()
	}
	manager := newConntrackMgr()
	manager.line = line
	if t.localIP.Is4() && !t.ip.Equal(t.localIP.AsSlice()) {
		manager.updateVIP(t.localIP, netip.AddrFrom4([4]byte(t.ip)))
	}
	t.conntrackMgrs[nodeGroupID] = manager
	return manager, nil
}

func (t *L3Tunnel) evictConn(nodeGroupID string, conn *l3TunnelConn) {
	t.connsMu.Lock()
	removed := false
	if existing := t.conns[nodeGroupID]; existing == conn {
		delete(t.conns, nodeGroupID)
		removed = true
	}
	t.connsMu.Unlock()
	if removed {
		_ = conn.Close()
		if r := t.client.route(nodeGroupID); r != nil && r.active() == conn.line {
			r.requestCheck()
			t.startReconnect(nodeGroupID)
		}
	}
}

func (t *L3Tunnel) evictStaleConns(route *nodeRoute, next nodeLine) {
	t.connsMu.Lock()
	stale := make([]*l3TunnelConn, 0)
	for group, mgr := range t.conntrackMgrs {
		if t.client.route(group) == route && mgr.line != next {
			// Invalidate the old tokens even if the route changes back before
			// the next application packet opens a connection.
			delete(t.conntrackMgrs, group)
			mgr.close()
		}
	}
	for group, conn := range t.conns {
		if t.client.route(group) == route && conn.line != next {
			delete(t.conns, group)
			stale = append(stale, conn)
		}
	}
	t.connsMu.Unlock()

	for _, conn := range stale {
		log.DebugPrintf("l3-tunnel best node changed, closing stale connection to %s", conn.line.target)
		_ = conn.Close()
	}
}

func (t *L3Tunnel) forwardFromConn(nodeGroupID string, conn *l3TunnelConn) {
	for {
		pkt, err := conn.ReadPacket()
		if err != nil {
			t.evictConn(nodeGroupID, conn)
			return
		}
		logPacket("recv", pkt)
		select {
		case t.dataChan <- pkt:
		case <-t.closeCh:
			return
		case <-conn.closeCh:
			return
		}
	}
}

func (t *L3Tunnel) startReconnect(nodeGroupID string) {
	if t.client == nil || t.connect == nil {
		return
	}
	select {
	case <-t.closeCh:
		return
	default:
	}
	t.connsMu.Lock()
	if t.conns[nodeGroupID] != nil || t.connecting[nodeGroupID] != nil {
		t.connsMu.Unlock()
		return
	}
	if t.connecting == nil {
		t.connecting = make(map[string]*l3TunnelConnectCall)
	}
	call := newL3ConnectCall()
	t.connecting[nodeGroupID] = call
	t.connsMu.Unlock()
	go t.connectWithRetry(nodeGroupID, call, false)
}

func (t *L3Tunnel) connectWithRetry(nodeGroupID string, call *l3TunnelConnectCall, immediate bool) {
	interval := t.reconnectInterval
	if interval <= 0 {
		interval = defaultReconnectInterval
	}
	for attempt := 0; ; attempt++ {
		if !immediate || attempt > 0 {
			timer := time.NewTimer(interval)
			select {
			case <-timer.C:
			case <-t.closeCh:
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				t.finishConnect(nodeGroupID, call, nil, net.ErrClosed)
				return
			}
		}
		conn, err := t.connectConn(nodeGroupID)
		if err == nil {
			t.finishConnect(nodeGroupID, call, conn, nil)
			return
		}
		var failure *lineError
		if !errors.As(err, &failure) && !errors.Is(err, errNoLine) {
			t.finishConnect(nodeGroupID, call, nil, err)
			return
		}
		log.DebugPrintf("l3-tunnel connect attempt %d failed for group %s: %v", attempt+1, nodeGroupID, err)
	}
}

func (t *L3Tunnel) finishConnect(nodeGroupID string, call *l3TunnelConnectCall, conn *l3TunnelConn, err error) {
	if err == nil {
		t.updateVIP(nodeGroupID, conn, call, conn.initialVIP)
	}
	t.connsMu.Lock()
	if t.connecting[nodeGroupID] != call {
		t.connsMu.Unlock()
		if conn != nil {
			_ = conn.Close()
		}
		return
	}
	if err == nil {
		select {
		case <-t.closeCh:
			err = net.ErrClosed
		default:
			if !t.currentLineLocked(nodeGroupID, conn) {
				// A switch won the race with the handshake. Retry on the new
				// line with the same waiters, without shutting down the TUN.
				t.connsMu.Unlock()
				_ = conn.Close()
				go t.connectWithRetry(nodeGroupID, call, true)
				return
			}
			conn.onVIP = func(ips []net.IP) { t.updateVIP(nodeGroupID, conn, nil, ips) }
			t.conns[nodeGroupID] = conn
			go conn.authLoop()
			go conn.readLoop()
			go conn.heartbeatLoop()
		}
	}
	delete(t.connecting, nodeGroupID)
	call.conn = conn
	call.err = err
	close(call.done)
	t.connsMu.Unlock()
	if err != nil && conn != nil {
		_ = conn.Close()
	} else if err == nil {
		go t.forwardFromConn(nodeGroupID, conn)
	}
}
