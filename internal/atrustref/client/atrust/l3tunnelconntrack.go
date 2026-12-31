package atrust

import (
	"container/list"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"uneasyconnect/internal/atrustref/internal/zctcpip"
)

const (
	defaultConntrackMaxEntries = 16384
	defaultPendingPacketLimit  = 1024
	tcpOutboundSynTTL          = 60 * time.Second
	tcpInboundSynTTL           = 120 * time.Second
	tcpSynAckTTL               = 60 * time.Second
	tcpResetTTL                = 90 * time.Second
	tcpInboundFirstClosedTTL   = 120 * time.Second
	tcpOutboundFirstClosedTTL  = 30 * time.Second
	tcpEstablishedTTL          = 6 * time.Hour
	udpConntrackTTL            = 120 * time.Second
	icmpConntrackTTL           = 30 * time.Second
	defaultConntrackTTL        = 60 * time.Second
)

const (
	tcpStateReset               = 0
	tcpStateInboundSyn          = 1
	tcpStateOutboundSyn         = 2
	tcpStateSynAck              = 3
	tcpStateEstablished         = 4
	tcpStateInboundFin          = 5
	tcpStateInboundFirstClosed  = 7
	tcpStateOutboundFin         = 9
	tcpStateOutboundFirstClosed = 10
)

var errConntrackEvicted = errors.New("l3-tunnel conntrack evicted")
var errPendingPacketCacheFull = errors.New("l3-tunnel pending packet cache full")

type conntrackAuthJob struct {
	conntrack *conntrack
	meta      packetMeta
}

// A socket can send to two domain aliases that resolve to the same
// destination. The node only sees the translated tuple in its data frames.
type flowOrigin struct {
	key   string
	alias netip.Addr
}

type conntrack struct {
	key          string
	origin       flowOrigin
	originalID   uint16
	authID       uint64
	connectToken string
	appID        string
	authCh       chan struct{}
	authErr      error
	authStarted  uint32
	authTimeouts int
	authMeta     packetMeta
	authDeadline time.Time
	authRetryAt  time.Time
	sendMu       sync.Mutex
	pending      [][]byte
	lastSeen     time.Time
	expiresAt    time.Time
	tcpState     uint8
	tcpSeq       uint32
	tcpTTL       time.Duration
	lruElement   *list.Element
}

type conntrackMgr struct {
	line       nodeLine
	mu         sync.Mutex
	localIP    netip.Addr
	wireIP     netip.Addr
	nextAuthID uint64
	byKey      map[string]*conntrack
	byOrigin   map[flowOrigin]*conntrack
	byID       map[uint64]*conntrack
	lru        list.List
	ttl        time.Duration
	maxEntries int
	now        func() time.Time
	closed     bool
}

func (m *conntrackMgr) updateVIP(local, wire netip.Addr) {
	m.mu.Lock()
	defer m.mu.Unlock()
	// Tokens and queued packets belong to the old source address. Keep
	// nextAuthID monotonic so a late response cannot authorize a new flow.
	for _, ct := range m.byKey {
		m.removeLocked(ct, errConntrackEvicted)
	}
	m.localIP, m.wireIP = local, wire
}

func newConntrackMgr() *conntrackMgr {
	return &conntrackMgr{
		byKey:      make(map[string]*conntrack),
		byOrigin:   make(map[flowOrigin]*conntrack),
		byID:       make(map[uint64]*conntrack),
		maxEntries: defaultConntrackMaxEntries,
		now:        time.Now,
	}
}

func (m *conntrackMgr) getByID(authID uint64) *conntrack {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.byID[authID]
}

func (m *conntrackMgr) getByAuthResponseIP(ip authIP) *conntrack {
	m.mu.Lock()
	defer m.mu.Unlock()
	var matched *conntrack
	for _, ct := range m.byKey {
		meta := ct.authMeta
		if authIPType(meta.atype) == ip.Atype && (ip.Protocol == 0 || ip.Protocol == meta.proto) && meta.srcPort == ip.SrcPort && meta.dstPort == ip.DestPort &&
			meta.srcIP.Equal(net.ParseIP(ip.SrcAddr)) && meta.dstIP.Equal(net.ParseIP(ip.DestAddr)) {
			// Without a hash a reply can be ambiguous, e.g. two pending
			// echo authorizations to the same server. Never guess the token.
			if matched != nil {
				return nil
			}
			matched = ct
		}
	}
	return matched
}

func (m *conntrackMgr) getOrCreate(meta packetMeta, appID string) *conntrack {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.wireIP.IsValid() && !meta.srcIP.Equal(m.localIP.AsSlice()) {
		return nil
	}
	if m.localIP != m.wireIP {
		meta.srcIP = m.wireIP.AsSlice()
		meta.key = connTrackKey(meta)
	}
	origin := flowOrigin{meta.key, meta.alias}
	now := m.now()
	m.removeExpiredLocked(now)
	if ct := m.byOrigin[origin]; ct != nil {
		if ct.appID != appID || ct.authMeta.domain != meta.domain {
			return nil
		}
		ct.lastSeen = now
		m.lru.MoveToBack(ct.lruElement)
		return ct
	}
	m.nextAuthID++
	originalID := meta.sourceID()
	if m.byKey[meta.key] != nil {
		// Preserve the port or echo identifier unless already in use on the
		// wire. Both indices expire together on eviction and line changes.
		for i := uint64(0); i < 16384; i++ {
			id := 49152 + uint16((m.nextAuthID+i)%16384)
			if meta.echo {
				meta.echoID = id
			} else {
				meta.srcPort = id
			}
			meta.key = connTrackKey(meta)
			if m.byKey[meta.key] == nil {
				break
			}
		}
		if m.byKey[meta.key] != nil {
			return nil
		}
	}
	ct := &conntrack{
		authMeta:   meta,
		key:        meta.key,
		origin:     origin,
		originalID: originalID,
		authID:     m.nextAuthID,
		appID:      appID,
		authCh:     make(chan struct{}),
		lastSeen:   now,
		expiresAt:  now.Add(defaultConntrackTTL),
	}
	if m.closed {
		ct.authErr = net.ErrClosed
		close(ct.authCh)
		return ct
	}
	if len(m.byKey) >= m.maxEntries {
		m.removeOldestLocked()
	}
	ct.lruElement = m.lru.PushBack(ct)
	m.byKey[ct.key] = ct
	m.byOrigin[origin] = ct
	m.byID[ct.authID] = ct
	return ct
}

func (m *conntrackMgr) observePacket(key string, packet []byte, incoming bool) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	ct := m.byKey[key]
	if ct == nil {
		// After a VIP change, never inject stale replies into the local
		// interface or guess an untranslated destination for unknown flows.
		return incoming && !m.closed && !m.wireIP.IsValid()
	}
	now := m.now()
	ct.lastSeen = now
	m.lru.MoveToBack(ct.lruElement)
	ipPacket := zctcpip.IPv4Packet(packet)
	if !ipPacket.Valid() {
		ct.expiresAt = now.Add(defaultConntrackTTL)
		return true
	}
	if incoming && (ct.authMeta.alias.IsValid() || ct.originalID != ct.authMeta.sourceID()) {
		rewriteFlow(ipPacket, ct.authMeta.alias, true, ct.originalID)
	}
	if incoming && m.localIP != m.wireIP {
		rewriteIP(ipPacket, m.localIP, false)
	}
	switch ipPacket.Protocol() {
	case zctcpip.TCP:
		tcpPacket := zctcpip.TCPPacket(ipPacket.Payload())
		if !tcpPacket.Valid() {
			ct.expiresAt = now.Add(defaultConntrackTTL)
			return true
		}
		direction := 0
		if incoming {
			direction = 1
		}
		ct.observeTCP(tcpPacket, direction)
		ct.expiresAt = now.Add(ct.tcpTTL)
	case zctcpip.UDP:
		ct.expiresAt = now.Add(udpConntrackTTL)
	case zctcpip.ICMP:
		ct.expiresAt = now.Add(icmpConntrackTTL)
	default:
		ct.expiresAt = now.Add(defaultConntrackTTL)
	}
	return true
}

func (ct *conntrack) observeTCP(packet zctcpip.TCPPacket, direction int) {
	flags := packet.Flags()
	if flags&zctcpip.TCPRst != 0 {
		ct.tcpState = tcpStateReset
		ct.tcpTTL = tcpResetTTL
		return
	}
	if ct.tcpTTL == 0 {
		ct.tcpTTL = defaultConntrackTTL
	}
	sequence := binary.BigEndian.Uint32(packet[4:8])
	acknowledgment := binary.BigEndian.Uint32(packet[8:12])

	switch ct.tcpState {
	case tcpStateReset:
		if flags&zctcpip.TCPSyn == 0 {
			return
		}
		ct.tcpSeq = sequence
		if direction == 1 {
			ct.tcpState = tcpStateInboundSyn
			ct.tcpTTL = tcpInboundSynTTL
		} else {
			ct.tcpState = tcpStateOutboundSyn
			ct.tcpTTL = tcpOutboundSynTTL
		}
	case tcpStateInboundSyn:
		if direction != 0 || flags&zctcpip.TCPSyn == 0 {
			return
		}
		if flags&zctcpip.TCPAck != 0 && acknowledgment == ct.tcpSeq+1 {
			ct.tcpState = tcpStateEstablished
			ct.tcpTTL = tcpEstablishedTTL
			return
		}
		ct.tcpState = tcpStateSynAck
		ct.tcpSeq = sequence
		ct.tcpTTL = tcpSynAckTTL
	case tcpStateOutboundSyn:
		if direction == 1 && flags&(zctcpip.TCPSyn|zctcpip.TCPAck) == zctcpip.TCPSyn|zctcpip.TCPAck && acknowledgment == ct.tcpSeq+1 {
			ct.tcpState = tcpStateSynAck
			ct.tcpSeq = sequence
			ct.tcpTTL = tcpSynAckTTL
		}
	case tcpStateSynAck:
		if direction == 0 && flags&zctcpip.TCPAck != 0 && acknowledgment == ct.tcpSeq+1 {
			ct.tcpState = tcpStateEstablished
			ct.tcpTTL = tcpEstablishedTTL
			return
		}
		ct.observeTCPFin(flags, direction)
	case tcpStateEstablished:
		ct.observeTCPFin(flags, direction)
	case tcpStateInboundFin:
		if direction == 0 && flags&zctcpip.TCPFin != 0 {
			ct.tcpState = tcpStateInboundFirstClosed
			ct.tcpTTL = tcpInboundFirstClosedTTL
		}
	case tcpStateOutboundFin:
		if direction == 1 && flags&zctcpip.TCPFin != 0 {
			ct.tcpState = tcpStateOutboundFirstClosed
			ct.tcpTTL = tcpOutboundFirstClosedTTL
		}
	}
}

func (ct *conntrack) observeTCPFin(flags uint16, direction int) {
	if flags&zctcpip.TCPFin == 0 {
		return
	}
	if direction == 1 {
		ct.tcpState = tcpStateInboundFin
	} else {
		ct.tcpState = tcpStateOutboundFin
	}
}

func (m *conntrackMgr) markAuth(authID uint64, token string, err error) {
	m.completeAuth(authID, token, err)
}

func (m *conntrackMgr) completeAuth(authID uint64, token string, err error) (*conntrack, [][]byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ct := m.byID[authID]
	if ct == nil {
		return nil, nil
	}
	select {
	case <-ct.authCh:
		return nil, nil
	default:
	}
	packets := ct.pending
	ct.pending = nil
	ct.authDeadline = time.Time{}
	if token != "" {
		ct.connectToken = token
	}
	ct.authErr = err
	close(ct.authCh)
	if err != nil {
		m.removeIndexesLocked(ct)
		return ct, nil
	}
	return ct, packets
}

func (m *conntrackMgr) cachePacket(ct *conntrack, packet []byte) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.byKey[ct.key] != ct {
		select {
		case <-ct.authCh:
			return false, ct.authErr
		default:
			return false, errConntrackEvicted
		}
	}
	select {
	case <-ct.authCh:
		return false, ct.authErr
	default:
	}
	if len(ct.pending) >= defaultPendingPacketLimit {
		return false, errPendingPacketCacheFull
	}
	copyOfPacket := append([]byte(nil), packet...)
	ct.pending = append(ct.pending, copyOfPacket)
	return true, nil
}

func (m *conntrackMgr) authResult(ct *conntrack) (string, error, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	select {
	case <-ct.authCh:
		return ct.connectToken, ct.authErr, true
	default:
		return "", nil, false
	}
}

func (m *conntrackMgr) nextAuthBatch(limit int) ([]conntrackAuthJob, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	jobs := make([]conntrackAuthJob, 0, limit)
	more := false
	for element := m.lru.Front(); element != nil; element = element.Next() {
		ct := element.Value.(*conntrack)
		if ct.authStarted != 0 || len(ct.pending) == 0 || m.now().Before(ct.authRetryAt) {
			continue
		}
		if len(jobs) >= limit {
			more = true
			break
		}
		ct.authStarted = 1
		jobs = append(jobs, conntrackAuthJob{conntrack: ct, meta: ct.authMeta})
	}
	return jobs, more
}

func (m *conntrackMgr) markAuthSent(authID uint64, deadline time.Time) {
	m.mu.Lock()
	if ct := m.byID[authID]; ct != nil {
		select {
		case <-ct.authCh:
		default:
			ct.authDeadline = deadline
		}
	}
	m.mu.Unlock()
}

func (m *conntrackMgr) expireAuth(now time.Time, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for element := m.lru.Front(); element != nil; {
		next := element.Next()
		ct := element.Value.(*conntrack)
		if !ct.authDeadline.IsZero() && !now.Before(ct.authDeadline) {
			ct.authTimeouts++
			if ct.authTimeouts < defaultAuthMaxAttempts {
				ct.authStarted = 0
				ct.authDeadline = time.Time{}
				ct.authRetryAt = now
			} else {
				m.removeLocked(ct, err)
			}
		}
		element = next
	}
}

func (m *conntrackMgr) retryAuth(authID uint64, delay time.Duration) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	ct := m.byID[authID]
	if ct == nil {
		return false
	}
	select {
	case <-ct.authCh:
		return false
	default:
	}
	ct.authStarted = 0
	ct.authDeadline = time.Time{}
	ct.authRetryAt = m.now().Add(delay)
	return true
}

func (m *conntrackMgr) removeExpired() {
	m.mu.Lock()
	m.removeExpiredLocked(m.now())
	m.mu.Unlock()
}

func (m *conntrackMgr) removeExpiredLocked(now time.Time) {
	for element := m.lru.Front(); element != nil; {
		next := element.Next()
		ct := element.Value.(*conntrack)
		expiresAt := ct.expiresAt
		if m.ttl > 0 {
			expiresAt = ct.lastSeen.Add(m.ttl)
		}
		if !now.Before(expiresAt) {
			m.removeLocked(ct, errConntrackEvicted)
		}
		element = next
	}
}

func (m *conntrackMgr) removeOldestLocked() {
	if element := m.lru.Front(); element != nil {
		m.removeLocked(element.Value.(*conntrack), errConntrackEvicted)
	}
}

func (m *conntrackMgr) removeLocked(ct *conntrack, err error) {
	m.removeIndexesLocked(ct)
	ct.pending = nil
	select {
	case <-ct.authCh:
	default:
		ct.authErr = err
		close(ct.authCh)
	}
}

func (m *conntrackMgr) removeIndexesLocked(ct *conntrack) {
	if m.byOrigin[ct.origin] == ct {
		delete(m.byOrigin, ct.origin)
	}
	if m.byKey[ct.key] == ct {
		delete(m.byKey, ct.key)
	}
	if m.byID[ct.authID] == ct {
		delete(m.byID, ct.authID)
	}
	if ct.lruElement != nil {
		m.lru.Remove(ct.lruElement)
		ct.lruElement = nil
	}
}

func (m *conntrackMgr) close() {
	m.mu.Lock()
	m.closed = true
	for _, ct := range m.byKey {
		m.removeLocked(ct, net.ErrClosed)
	}
	m.mu.Unlock()
}
