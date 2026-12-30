package client

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"uneasyconnect/internal/mappingdns"
	"uneasyconnect/internal/systemtun"
)

// One privilege lease outlives the session that first requested it.
func (s *session) acquireTUN(ctx context.Context) error {
	m := s.manager
	m.tunMu.Lock()
	defer m.tunMu.Unlock()
	if m.tunUsers == 0 && m.AcquireTUN != nil {
		open, release, err := m.AcquireTUN(ctx)
		if err != nil {
			return err
		}
		m.tunBackend, m.tunRelease = open, release
	}
	m.tunUsers++
	s.openTUN = m.tunBackend
	return nil
}
func (s *session) releaseTUN() {
	m := s.manager
	m.tunMu.Lock()
	defer m.tunMu.Unlock()
	m.tunUsers--
	if m.tunUsers == 0 {
		if m.tunRelease != nil {
			m.tunRelease()
		}
		m.tunBackend, m.tunRelease = nil, nil
	}
}

// Reservations persist over a member's login retries. The lookup table is
// published only after both kernel routes and DNS registration have succeeded.
func (s *session) attachTUN(ctx context.Context, cfg *Config, ip netip.Addr, peer *tunPeer) (string, []systemtun.RouteEvent, error) {
	m := s.manager
	m.tunMu.Lock()
	defer m.tunMu.Unlock()
	id := s.routeOwner
	if id == "" || s.settings == nil || ctx.Err() != nil {
		return "", nil, errors.New("共享 TUN 需要有效的配置名称")
	}
	h := m.tun
	if h == nil {
		h = newSharedTUN(*s.settings, ip)
	}
	identity := unifiedIdentity{cfg.Protocol, cfg.Server, cfg.Username, cfg.ATrustDomain}
	if other := h.members[id]; other != nil && other != s {
		return "", nil, &sessionConflict{errors.New("共享 TUN 中存在同名配置，请设置不同的 network.unified_id")}
	}
	if previous, ok := h.identities[id]; ok && previous != identity {
		return "", nil, &sessionConflict{errors.New("共享 TUN 的配置名称已绑定其他 VPN 服务器或账号，请设置不同的 network.unified_id")}
	}
	h.mu.RLock()
	scopes := maps.Clone(h.scopes)
	h.mu.RUnlock()
	scopes[id] = peer.tunScope
	joined := maps.Clone(h.members)
	joined[id] = s
	events, err := m.installShared(h, joined, scopes, s.openTUN)
	if err != nil {
		if m.tun == nil {
			err = errors.Join(err, m.closeShared(h))
		}
		return "", events, err
	}
	m.tun = h
	h.identities[id] = identity
	h.members = joined
	h.mu.Lock()
	h.scopes = scopes
	h.online[id] = peer
	if h.failure != nil {
		peer.failed <- h.failure
	}
	h.mu.Unlock()
	m.mu.Lock()
	s.plan = peer.plan
	s.ip = ip
	s.retrying = false
	m.mu.Unlock()
	return h.link.InterfaceName(), events, nil
}

func (s *session) offlineTUN(peer *tunPeer) {
	m := s.manager
	m.tunMu.Lock()
	h := m.tun
	h.mu.Lock()
	delete(h.online, s.routeOwner)
	h.mu.Unlock()
	m.mu.Lock()
	s.tunReady = false
	m.mu.Unlock()
	m.tunMu.Unlock()
	peer.cancel()
	peer.pending.Wait()
}

// Called before releasing the last elevation lease. An offline snapshot
// continues to block ambiguous requests until the shared device is closed.
func (s *session) leaveTUN() error {
	m := s.manager
	m.tunMu.Lock()
	defer m.tunMu.Unlock()
	h := m.tun
	if h == nil || h.members[s.routeOwner] != s {
		return nil
	}
	delete(h.members, s.routeOwner)
	if len(h.members) == 0 {
		m.tun = nil
		return m.closeShared(h)
	}
	_, err := m.installShared(h, h.members, h.scopes, nil)
	if err != nil {
		h.fail(err)
	}
	return err
}

// Keep pending prefixes and the interface's local IP reserved until the
// device has closed, even when opening it or undoing an update failed.
func (m *Manager) closeShared(h *sharedTUN) error {
	err := h.close()
	m.mu.Lock()
	m.tunRoutes = nil
	m.mu.Unlock()
	return err
}

func (h *sharedTUN) close() error {
	close(h.done)
	var err error
	if h.unmap != nil {
		err = h.unmap()
	}
	if h.resolver != nil {
		err = errors.Join(err, h.resolver.Close())
	}
	if h.link != nil {
		err = errors.Join(err, h.link.Close())
	}
	if h.forward != nil {
		err = errors.Join(err, h.forward.Close())
	}
	return err
}
func (h *sharedTUN) fail(err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.failure != nil {
		return
	}
	h.failure = &stopReconnectError{err}
	for _, peer := range h.online {
		peer.failed <- h.failure
	}
}
func (h *sharedTUN) watch(ch <-chan error) {
	select {
	case <-h.done:
	case err := <-ch:
		if err == nil {
			err = errors.New("共享 TUN 已关闭")
		}
		h.fail(err)
	}
}

func (h *sharedTUN) union(members map[string]*session, scopes map[string]*tunScope) (systemtun.Plan, netip.Prefix, error) {
	var plan systemtun.Plan
	var names []string
	var occupied []netip.Prefix
	needAliases := false
	for _, id := range slices.Sorted(maps.Keys(scopes)) {
		scope := scopes[id]
		p := scope.plan
		if members[id] == nil {
			// Keep previously covered explicit destinations blocked. Do not
			// capture unrelated routes from a disconnected full-tunnel VPN.
			for key, owner := range h.settings.Routes {
				if owner != id {
					continue
				}
				host, _ := SplitNetworkRule(key)
				r, e := parseExclusion(host)
				if e != nil {
					continue
				}
				for _, old := range p.Routes {
					if r.Overlaps(old) {
						if old.Bits() > r.Bits() {
							plan.Routes = append(plan.Routes, old)
						} else {
							plan.Routes = append(plan.Routes, r)
						}
					}
				}
			}
			continue
		}
		for _, r := range p.Routes {
			// Replace per-gateway alias pools with one shared pool.
			if !p.Manual && r == scope.pool {
				continue
			}
			plan.Routes = append(plan.Routes, r)
		}
		plan.Guarded = append(plan.Guarded, p.Guarded...)
		plan.Required = append(plan.Required, p.Required...)
		// Upstream DNS goes through the selected private VPN stack. Only
		// the shared local resolver is advertised to the operating system.
		plan.Required = append(plan.Required, p.DNS...)
		plan.Optional = append(plan.Optional, p.Optional...)
		plan.Exclude = append(plan.Exclude, p.Exclude...)
		plan.Manual = plan.Manual || p.Manual
		occupied = append(occupied, p.Bypass...)
		for _, r := range p.Routes {
			if r != scope.pool && r.Bits() >= 15 {
				occupied = append(occupied, r)
			}
		}
		names = append(names, p.Mappings...)
		names = append(names, scope.domains...)
		needAliases = needAliases || len(scope.domains) > 0
		if len(p.DNS) > 0 {
			if len(p.Domains) == 0 {
				names = append(names, ".")
			}
			for _, d := range p.Domains {
				names = append(names, d, "."+d)
			}
		}
		for _, ip := range slices.SortedFunc(maps.Keys(scope.pendingRoutes), netip.Addr.Compare) {
			plan.Routes = append(plan.Routes, netip.PrefixFrom(ip, 32))
			plan.Required = append(plan.Required, ip)
		}
	}
	if len(scopes) > 1 && len(names) > 0 {
		needAliases = true
	}
	for key, owner := range h.settings.Routes {
		host, _ := SplitNetworkRule(key)
		if r, err := parseExclusion(host); err == nil {
			if r.Bits() >= 15 {
				occupied = append(occupied, r)
			}
			continue
		}
		// A rule that only targets a SOCKS profile must not register a
		// system resolver. Keep reservations for previously joined peers.
		if scopes[owner] == nil {
			continue
		}
		names = append(names, strings.TrimPrefix(host, "*"))
		needAliases = true
	}
	slices.Sort(names)
	plan.Mappings = slices.Compact(names)
	if plan.Manual {
		plan.Optional = nil
	}
	pool := h.pool
	if needAliases || pool.IsValid() {
		avoid := func(p netip.Prefix) bool {
			return p.Contains(h.self) || slices.ContainsFunc(plan.Exclude, p.Contains) || slices.ContainsFunc(plan.Required, p.Contains) || slices.ContainsFunc(occupied, p.Overlaps)
		}
		if !pool.IsValid() {
			for bits := 20; bits <= 24 && !pool.IsValid(); bits++ {
				for i := 0; i < 512; i += 1 << (24 - bits) {
					candidate := netip.PrefixFrom(netip.AddrFrom4([4]byte{198, 18 + byte(i>>8), byte(i), 0}), bits)
					if !avoid(candidate) {
						pool = candidate
						break
					}
				}
			}
		}
		if !pool.IsValid() || avoid(pool) {
			return plan, pool, errors.New("共享 TUN 域名虚拟地址池与已有路由冲突，请检查 198.18.0.0/15 范围")
		}
		plan.Routes = append(plan.Routes, pool)
	}
	for _, ip := range plan.Guarded {
		if ip == h.self {
			return plan, pool, systemtun.ErrGuardedRoute
		}
	}
	p, err := systemtun.Normalize(plan)
	return p, pool, err
}

func (m *Manager) installShared(h *sharedTUN, members map[string]*session, scopes map[string]*tunScope, open systemtun.Backend) ([]systemtun.RouteEvent, error) {
	h.mu.RLock()
	failure := h.failure
	h.mu.RUnlock()
	if failure != nil {
		return nil, failure
	}
	p, pool, err := h.union(members, scopes)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	for _, s := range m.sessions {
		for ip := range s.endpoints {
			if ip == h.self || p.Contains(ip) {
				e := &sessionConflict{fmt.Errorf("共享 TUN 路由会影响「%s」连接 VPN 服务器 %s，请检查分流规则。", s.displayName(), ip)}
				m.mu.Unlock()
				return nil, e
			}
		}
	}
	// Protect both sets from concurrent underlay dials until commit.
	self := netip.PrefixFrom(h.self, 32)
	m.tunRoutes = slices.Concat(h.plan.Routes, p.Routes, []netip.Prefix{self})
	m.mu.Unlock()
	var report systemtun.RouteEvents
	p.Report = report.Record
	err = h.install(p, open)
	if err == nil {
		p.Report = nil
		h.plan = p
		h.mu.Lock()
		h.pool = pool
		h.mu.Unlock()
		if report.Err != nil {
			h.fail(report.Err)
			err = report.Err
		}
	}
	var rollback *systemtun.RouteRollbackError
	if errors.As(err, &rollback) {
		// The helper's asynchronous failure notification may arrive later.
		// Block new grants now and retain both plans until teardown.
		h.fail(err)
	}
	h.mu.RLock()
	failure = h.failure
	h.mu.RUnlock()
	if failure != nil || err != nil && m.tun == nil {
		if err == nil {
			err = failure
		}
		return report.Events, err
	}
	m.mu.Lock()
	m.tunRoutes = append(slices.Clip(h.plan.Routes), self)
	m.mu.Unlock()
	return report.Events, err
}

func (h *sharedTUN) install(p systemtun.Plan, open systemtun.Backend) error {
	if len(p.Mappings) > 0 && h.resolver == nil {
		server, err := mappingdns.StartRouter(context.Background(), h.dns)
		if err != nil {
			return err
		}
		h.resolver = server
		go h.watch(server.Errors())
	}
	if h.link == nil {
		if open == nil {
			open = systemtun.OpenLocal
		}
		f, err := systemtun.NewForwarder(h.dial)
		if err != nil {
			return err
		}
		h.forward = f
		h.link, err = open(h.self, f, p)
		if err != nil {
			return err
		}
		go h.watch(h.link.Errors())
		if len(p.Mappings) > 0 {
			h.unmap, err = h.link.MapDNS(h.resolver.Address())
		}
		return err
	}
	if equalTUNPlan(h.plan, p) {
		return nil
	}
	updater, ok := h.link.(systemtun.UpdatableLink)
	if !ok {
		return errors.New("当前 TUN 后端无法在线更新路由")
	}
	changed := !slices.Equal(p.Mappings, h.plan.Mappings)
	if changed && h.unmap != nil {
		if err := h.unmap(); err != nil {
			h.fail(err)
			return err
		}
		h.unmap = nil
	}
	err := updater.Update(p)
	if err == nil && changed && len(p.Mappings) > 0 {
		h.unmap, err = h.link.MapDNS(h.resolver.Address())
		if err != nil {
			if rollback := updater.Update(h.plan); rollback != nil {
				h.fail(rollback)
				return errors.Join(err, rollback)
			}
		}
	}
	if err != nil && changed && len(h.plan.Mappings) > 0 {
		var restore error
		h.unmap, restore = h.link.MapDNS(h.resolver.Address())
		if restore != nil {
			h.fail(restore)
			return errors.Join(err, restore)
		}
	}
	return err
}

func equalTUNPlan(a, b systemtun.Plan) bool {
	return a.Manual == b.Manual && slices.Equal(a.Routes, b.Routes) && slices.Equal(a.Guarded, b.Guarded) && slices.Equal(a.Required, b.Required) && slices.Equal(a.Optional, b.Optional) && slices.Equal(a.Exclude, b.Exclude) && slices.Equal(a.Mappings, b.Mappings)
}

func (s *session) learnTUN(peer *tunPeer, ip netip.Addr, add bool) error {
	m := s.manager
	m.tunMu.Lock()
	defer m.tunMu.Unlock()
	h := m.tun
	if h == nil || h.members[s.routeOwner] != s || h.online[s.routeOwner] != peer || peer.ctx.Err() != nil || h.pool.Contains(ip) || ip == h.self {
		return errors.New("invalid shared TUN route")
	}
	// Publish a grant only after its route has been verified by the OS.
	if add {
		peer.pendingRoutes[ip] = true
	} else {
		delete(peer.pendingRoutes, ip)
	}
	_, err := m.installShared(h, h.members, h.scopes, nil)
	if err != nil {
		if add {
			delete(peer.pendingRoutes, ip)
		} else {
			peer.pendingRoutes[ip] = true
		}
		return err
	}
	if add {
		peer.learned.Store(ip, true)
	} else {
		peer.learned.Delete(ip)
	}
	m.mu.Lock()
	s.plan.Routes = slices.Clone(peer.plan.Routes)
	peer.learned.Range(func(k, v any) bool {
		s.plan.Routes = append(s.plan.Routes, netip.PrefixFrom(k.(netip.Addr), 32))
		return true
	})
	s.reportTunnel(h.link.InterfaceName())
	m.mu.Unlock()
	return nil
}
