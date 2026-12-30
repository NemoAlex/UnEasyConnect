package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"uneasyconnect/internal/atrustref/client/atrust/auth"
	diag "uneasyconnect/internal/diagnostic"
	"uneasyconnect/internal/resourceinfo"
	"uneasyconnect/internal/systemtun"
)

// TunnelInfo describes a running TUN. The slices are read-only snapshots.
type TunnelInfo struct {
	Interface string
	IP        netip.Addr
	DNS       []netip.Addr
	Routes    []netip.Prefix
}

type WebApplication struct{ Name, Address string }

// Manager owns reservations for the full lifetime of each Connect call,
// including intervals between attempts. Its zero value is ready to use.
type Manager struct {
	OnResources         func(string, []resourceinfo.Entry)
	GatewaySettingsPath string
	ConfirmSource       ConfirmSource
	OnWebApps           func(string, []WebApplication)
	// PasswordUI handles interactive changes for desktop sessions. Set before use.
	PasswordUI    PasswordUI
	ChallengeUI   ChallengeUI
	CertificateUI CertificateUI
	// AcquireTUN lets desktop sessions request temporary network privileges.
	AcquireTUN func(context.Context) (systemtun.Backend, func(), error)
	// OnProfile reports the gateway configured for this connection.
	OnProfile func(path, protocol, server string)
	OnDomains func(string, *DomainState)
	// OnDomainSaved applies just the saved domain to a matching editor revision.
	OnDomainSaved     func(apply func(*ProfileFile) bool)
	OnDomainSaveError func(path, message string)
	// OnTunnel receives the initial network and subsequent successful route changes.
	// It must enqueue the update without blocking or calling back into Manager.
	OnTunnel      func(path string, info TunnelInfo)
	mu            sync.Mutex
	unified       *unifiedHub
	tunMu         sync.Mutex // serializes changes to the shared device, never packet I/O
	tun           *sharedTUN
	tunBackend    systemtun.Backend
	tunRelease    func()
	tunUsers      int
	tunRoutes     []netip.Prefix // active and pending shared routes under mu
	sessions      map[string]*session
	aTrustCookies map[aTrustCookieScope][]auth.StoredCookie
}

type session struct {
	domains        *DomainState // protected by Manager.mu
	change         *DomainSwitch
	rememberDomain bool
	hub            *unifiedHub
	routeOwner     string
	settings       *GatewaySettings
	manager        *Manager
	openTUN        systemtun.Backend
	file           os.FileInfo
	label          string
	name           string
	endpoints      map[netip.Addr]bool
	pending        map[netip.Addr]bool
	dynamic        map[netip.Addr]bool
	generation     uint64
	plan           systemtun.Plan
	ip             netip.Addr
	listen         string
	retrying       bool
	tunReady       bool // A reservation alone is not proof of a working peer route.
}
type sessionKey struct{}
type profileNameKey struct{}

// WithProfileName preserves the desktop display name independently of the
// configuration file's path. It is only used in local conflict messages.
func WithProfileName(ctx context.Context, name string) context.Context {
	return context.WithValue(ctx, profileNameKey{}, name)
}

type sessionConflict struct{ error }

func (e *sessionConflict) Unwrap() error { return e.error }

// SessionConflictMessage recovers the actionable detail inside a wrapped
// transport error without exposing the request URL in the desktop prompt.
func SessionConflictMessage(err error) string {
	var conflict *sessionConflict
	if errors.As(err, &conflict) {
		return conflict.Error()
	}
	return ""
}

// Called with manager.mu held. CLI profiles from different directories may
// have the same file name. Never display an absolute path here.
func (s *session) displayName() string {
	dir := filepath.Base(filepath.Dir(s.label))
	duplicates, sameDir, position := 0, 0, 1
	for _, peer := range s.manager.sessions {
		if peer != s && peer.name == s.name {
			duplicates++
			if filepath.Base(filepath.Dir(peer.label)) == dir {
				sameDir++
			}
			if peer.label < s.label {
				position++
			}
		}
	}
	if sameDir != 0 || duplicates > 0 && (dir == "." || strings.ContainsAny(dir, "\r\n/\\")) {
		return fmt.Sprintf("%s（同名配置 %d）", s.name, position)
	}
	if duplicates > 0 {
		return fmt.Sprintf("%s（%s）", s.name, dir)
	}
	return s.name
}

func (m *Manager) acquire(path string) (*session, error) {
	return m.acquireNamed(path, "")
}

func (m *Manager) acquireNamed(path, name string) (*session, error) {
	file, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.sessions {
		if os.SameFile(file, s.file) || path == s.label {
			return nil, &sessionConflict{fmt.Errorf("「%s」已在运行，无需重复连接。", s.displayName())}
		}
	}
	if m.sessions == nil {
		m.sessions = make(map[string]*session)
	}
	if name == "" {
		name = filepath.Base(path)
		name = strings.TrimSuffix(strings.TrimSuffix(name, ".yaml"), ".yml")
	}
	name = strings.NewReplacer("\n", " ", "\r", " ").Replace(name)
	s := &session{manager: m, file: file, label: path, name: name, endpoints: make(map[netip.Addr]bool)}
	m.sessions[path] = s
	return s, nil
}
func (s *session) release() {
	s.manager.mu.Lock()
	var done chan struct{}
	if h := s.hub; h != nil {
		for server, peer := range h.members {
			if peer == s {
				delete(h.members, server)
			}
		}
		if len(h.members) == 0 {
			h.cancel()
			done = h.done
			s.manager.unified = nil
		}
	}
	if s.manager.sessions[s.label] == s {
		delete(s.manager.sessions, s.label)
	}
	s.manager.mu.Unlock()
	if done != nil {
		<-done
	}
}

// Connect runs until the caller cancels ctx or the session terminates.
// observe receives the bound SOCKS address when ready, or an empty address for TUN.
func (m *Manager) Connect(ctx context.Context, path string, out io.Writer, observe func(ready bool, listen string)) (result error) {
	return m.ConnectDomain(ctx, path, out, observe, nil)
}

// ConnectDomain uses a transient selection without editing the profile before authentication.
func (m *Manager) ConnectDomain(ctx context.Context, path string, out io.Writer, observe func(bool, string), change *DomainSwitch) (result error) {
	return m.ObserveDomain(ctx, path, out, func(event ConnectionEvent) {
		if observe != nil {
			observe(event.Ready, event.Listen)
		}
	}, change)
}

// ConnectionEvent describes one attempt using resolved, public access-mode names.
type ConnectionEvent struct {
	Path, Protocol, Mode, Listen string
	Ready                        bool
}

func (m *Manager) ObserveDomain(ctx context.Context, path string, out io.Writer, observe func(ConnectionEvent), change *DomainSwitch) (result error) {
	defer func() { diag.Printf(ctx, "session.end result=%s", diag.Result(result)) }()
	name, _ := ctx.Value(profileNameKey{}).(string)
	s, err := m.acquireNamed(path, name)
	if err != nil {
		ctx = diag.Start(ctx, "")
		return err
	}
	defer s.release()
	cfg, err := loadRuntime(ctx, path, "", "", false, m.ConfirmSource)
	if ctx.Err() != nil && errors.Is(err, context.Canceled) {
		return nil
	}
	ctx = diag.Start(ctx, cfg.Protocol)
	diag.Printf(ctx, "config.load result=%s", diag.Result(err))
	if err != nil {
		return err
	}
	cfg.session = s
	if change != nil {
		if err := cfg.setDomainSwitch(change); err != nil {
			return err
		}
	}
	if m.OnProfile != nil {
		m.OnProfile(path, cfg.Protocol, cfg.Server)
	}
	if cfg.Mode == "connect" || cfg.Mode == "unified_socks" {
		if err := s.configureNetwork(&cfg); err != nil {
			return err
		}
	}
	cfg.passwordUI = m.PasswordUI
	if cfg.Mode == "connect" {
		if err := s.acquireTUN(ctx); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		defer s.releaseTUN()
		defer func() { result = joinCleanup(result, s.leaveTUN()) }()
	}
	if cfg.Mode == "socks" {
		addr, err := netip.ParseAddrPort(cfg.Listen)
		if err != nil {
			return err
		}
		if addr.Port() != 0 {
			if err := s.reserveListener(addr.String()); err != nil {
				return err
			}
		}
	}
	return connect(context.WithValue(ctx, sessionKey{}, s), cfg, path, out, func(ready bool) {
		if observe != nil {
			event := ConnectionEvent{Path: path, Protocol: cfg.Protocol, Mode: cfg.Mode, Listen: s.listen, Ready: ready}
			if event.Mode == "connect" {
				event.Mode = "tun"
			}
			if cfg.unified != nil {
				event.Listen = cfg.unified.Listen
			}
			observe(event)
		}
	})
}

// Peers must agree on the IP assignments for their entire lifetime,
// including reconnects. Otherwise old and new plans could overlap.
func (s *session) configureNetwork(cfg *Config) error {
	m := s.manager
	settings, err := LoadGatewaySettings(m.GatewaySettingsPath)
	if err != nil {
		return err
	}
	owner := cfg.unifiedOwner()
	if cfg.Mode == "unified_socks" {
		cfg.unified = &settings
		cfg.Listen = settings.Listen
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, peer := range m.sessions {
		if peer == s || peer.settings == nil {
			continue
		}
		if !maps.Equal(settings.Routes, peer.settings.Routes) {
			return &sessionConflict{errors.New("网络冲突规则已修改，请先断开所有系统TUN 和 SOCKS5共享端口连接，再重新连接。")}
		}
		if peer.routeOwner == owner {
			for _, id := range settings.Routes {
				if id == owner {
					return &sessionConflict{fmt.Errorf("冲突规则同时指向当前配置和「%s」，请为同名配置设置不同的 network.unified_id。", peer.displayName())}
				}
			}
		}
	}
	s.settings, s.routeOwner = &settings, owner
	return nil
}

// Keep shared routes and the offline scope during a retry. The next attempt
// replaces its own reservation only after the device update succeeds.
func (s *session) beginRetry() {
	s.manager.mu.Lock()
	defer s.manager.mu.Unlock()
	s.generation++
	s.retrying = true
	s.domains = nil
	s.tunReady = false
	clear(s.endpoints)
	// This attempt's link is closed. A failed rollback no longer needs
	// to block reservations on the next attempt.
	clear(s.pending)
}

func (s *session) protect(ip netip.Addr) error {
	ip = ip.Unmap()
	if s == nil || !ip.Is4() {
		return nil
	}
	s.manager.mu.Lock()
	defer s.manager.mu.Unlock()
	if contains(s.manager.tunRoutes, ip) {
		return &stopReconnectError{&sessionConflict{fmt.Errorf("连接 VPN 需要的地址 %s 已由共享 TUN 使用，请检查分流规则。", ip)}}
	}
	for _, other := range s.manager.sessions {
		if other == s && s.retrying {
			continue
		}
		if other.pending[ip] || other.ip == ip || contains(other.plan.Routes, ip) {
			return &stopReconnectError{&sessionConflict{fmt.Errorf("连接 VPN 需要的地址 %s 正由「%s」使用。请检查分流规则后重试。", ip, other.displayName())}}
		}
	}
	s.endpoints[ip] = true
	return nil
}

func (s *session) protectEndpoint(ctx context.Context, ip netip.Addr) error {
	err := s.protect(ip)
	if err != nil {
		reportRoute(ctx, systemtun.RouteEvent{Prefix: netip.PrefixFrom(ip.Unmap(), 32), Action: "failed", Reason: "session_conflict", Source: "session"})
	}
	return err
}

// DNS may have rotated since the connection was opened. Keep actual socket
// endpoints outside broad routes as well as the currently advertised nodes.
func (s *session) excludeEndpoints(p systemtun.Plan) (systemtun.Plan, error) {
	if s != nil {
		s.manager.mu.Lock()
		for ip := range s.endpoints {
			if p.Contains(ip) {
				p.Exclude = append(p.Exclude, ip)
			}
		}
		s.manager.mu.Unlock()
	}
	return systemtun.Normalize(p)
}

func contains(routes []netip.Prefix, ip netip.Addr) bool {
	for _, r := range routes {
		if r.Contains(ip) {
			return true
		}
	}
	return false
}

// reserve replaces the previous attempt's plan only after checking all peers.
// A failed setup is released by Connect after the caller's cleanup completes.
func (s *session) reserve(ip netip.Addr, p systemtun.Plan) error {
	_, _, err := s.reserveTUN(ip, p, false)
	return err
}

type peerBypass struct {
	name   string
	routes []netip.Prefix
}

func (s *session) reserveTUN(ip netip.Addr, p systemtun.Plan, automatic bool) (systemtun.Plan, []peerBypass, error) {
	if s == nil {
		return p, nil, nil
	}
	s.manager.mu.Lock()
	defer s.manager.mu.Unlock()
	var peers []peerBypass
	requested := p.Routes
	for _, peer := range s.manager.sessions {
		for addr := range peer.pending {
			if addr == ip || contains(requested, addr) {
				return p, nil, &sessionConflict{peerRouteError(addr, peer.displayName())}
			}
		}
		for addr := range peer.endpoints {
			if addr == ip || contains(requested, addr) {
				if p.Report != nil {
					p.Report(systemtun.RouteEvent{Action: "failed", Reason: "session_conflict", Source: "session", Prefix: netip.PrefixFrom(addr, 32)})
				}
				return p, nil, &sessionConflict{fmt.Errorf("当前 VPN 的网络设置会影响「%s」连接服务器 %s。请调整分流规则，或改用 SOCKS5 模式。", peer.displayName(), addr)}
			}
		}
		if peer == s {
			continue
		}
		if automatic && !p.Manual && peer.tunReady && !peer.retrying {
			var skipped []netip.Prefix
			p, skipped = systemtun.Coexist(ip, p, peer.ip, peer.plan)
			if len(skipped) != 0 {
				peers = append(peers, peerBypass{peer.displayName(), skipped})
			}
		}
		if err := systemtun.Conflict(ip, p, peer.ip, peer.plan, peer.displayName()); err != nil {
			return p, nil, &sessionConflict{err}
		}
	}
	// systemtun.Open re-normalizes its copy. Keep our shared slices independent.
	p.Report = nil
	s.generation++
	s.dynamic = nil
	s.ip, s.plan = ip, p
	s.plan.Routes = slices.Clone(p.Routes)
	s.plan.Domains = slices.Clone(p.Domains)
	s.retrying = false
	s.tunReady = false
	return p, peers, nil
}

// Called with manager.mu held. A reserved plan is only ever appended to
// or replaced, so previous snapshots remain valid across retries.
func (s *session) reportTunnel(name string) {
	if notify := s.manager.OnTunnel; notify != nil {
		notify(s.label, TunnelInfo{Interface: name, IP: s.ip, DNS: slices.Clone(s.plan.DNS), Routes: slices.Clip(s.plan.Routes)})
	}
}

// A pending addition excludes conflicting endpoints and plans while the
// operating system (or the privileged helper) is working. Removal keeps
// the committed reservation until the OS has acknowledged the deletion.
func (s *session) addRoute(name string, ip netip.Addr, add func(string, netip.Addr) error) error {
	return s.changeRoute(name, ip, true, add)
}

func (s *session) changeRoute(name string, ip netip.Addr, adding bool, apply func(string, netip.Addr) error) error {
	if s == nil {
		return apply(name, ip)
	}
	m := s.manager
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.sessions[s.label] != s || s.retrying {
		return errors.New("inactive TUN session")
	}
	if s.pending[ip] {
		return errors.New("route update in progress")
	}
	if adding {
		if contains(s.plan.Routes, ip) {
			return nil
		}
		for _, peer := range m.sessions {
			if peer.pending[ip] || peer.endpoints[ip] || peer.ip == ip || contains(peer.plan.Routes, ip) {
				return &systemtun.SetupError{Stage: "route_add", Reason: "session_conflict", Source: "session", Prefix: netip.PrefixFrom(ip, 32), Err: peerRouteError(ip, peer.displayName())}
			}
		}
	} else if !s.dynamic[ip] {
		return errors.New("not a dynamic route")
	}
	generation := s.generation
	if s.pending == nil {
		s.pending = make(map[netip.Addr]bool)
	}
	s.pending[ip] = true
	m.mu.Unlock()
	err := apply(name, ip)
	m.mu.Lock()
	if m.sessions[s.label] != s || generation != s.generation {
		return errors.New("TUN session changed")
	}
	var rollback *systemtun.RouteRollbackError
	if adding && errors.As(err, &rollback) {
		// The OS may still route to this link. Do not publish the IP as
		// usable, or let a peer claim it before teardown.
		return err
	}
	delete(s.pending, ip)
	if err != nil {
		return err
	}
	prefix := netip.PrefixFrom(ip, 32)
	if adding {
		if s.dynamic == nil {
			s.dynamic = make(map[netip.Addr]bool)
		}
		s.dynamic[ip] = true
		s.plan.Routes = append(s.plan.Routes, prefix)
	} else {
		delete(s.dynamic, ip)
		if i := slices.Index(s.plan.Routes, prefix); i >= 0 {
			s.plan.Routes = append(s.plan.Routes[:i:i], s.plan.Routes[i+1:]...)
		}
	}
	s.reportTunnel(name)
	return nil
}

func (s *session) reserveListener(address string) error {
	if s == nil {
		return nil
	}
	s.manager.mu.Lock()
	defer s.manager.mu.Unlock()
	for _, peer := range s.manager.sessions {
		if peer != s && peer.listen == address {
			return &sessionConflict{fmt.Errorf("SOCKS5 地址 %s 已由「%s」使用，请更换监听端口。", address, peer.displayName())}
		}
	}
	s.listen = address
	return nil
}

type taggedWriter struct {
	mu  *sync.Mutex
	out io.Writer
	tag string
}

func (w taggedWriter) Write(b []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	prefix := "[" + w.tag + "] "
	_, err := fmt.Fprintln(w.out, prefix+strings.ReplaceAll(strings.TrimSuffix(string(b), "\n"), "\n", "\n"+prefix))
	if err != nil {
		return 0, err
	}
	return len(b), nil
}

func (m *Manager) runMany(ctx context.Context, paths []string, out io.Writer) error {
	var mu sync.Mutex
	results := make(chan error, len(paths))
	for _, path := range paths {
		go func() {
			w := taggedWriter{&mu, out, filepath.Base(path)}
			err := m.Connect(ctx, path, w, nil)
			if err != nil {
				fmt.Fprintln(w, err)
				err = fmt.Errorf("%s: %w", path, err)
			}
			results <- err
		}()
	}
	var failures []error
	for range paths {
		if err := <-results; err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

// ControlContext receives the resolved IP, including redirects and secondary
// nodes, before the OS connects the socket.
func (s *session) dialer(timeout time.Duration) *net.Dialer {
	d := &net.Dialer{Timeout: timeout}
	if s != nil {
		d.ControlContext = func(ctx context.Context, _, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return err
			}
			return s.protectEndpoint(ctx, ap.Addr())
		}
	}
	return d
}
