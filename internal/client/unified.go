package client

import (
	"context"
	"errors"
	"maps"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"

	"uneasyconnect/internal/diagnostic"
	"uneasyconnect/internal/protocol"
	"uneasyconnect/internal/socks5"
)

func unifiedTarget(address string) (string, uint16, error) {
	host, port, err := net.SplitHostPort(address)
	n, pe := strconv.ParseUint(port, 10, 16)
	if err != nil || pe != nil || n == 0 || host != strings.TrimSpace(host) {
		return "", 0, errors.New("invalid target")
	}
	if ip, e := netip.ParseAddr(host); e == nil {
		if !protocol.ValidHostIP(ip) {
			return "", 0, errors.New("invalid IPv4 target")
		}
	} else if host, err = protocol.NormalizeHost(host); err != nil {
		return "", 0, err
	}
	return host, uint16(n), nil
}

func (cfg *Config) unifiedOwner() string {
	if cfg.unifiedID != "" {
		return cfg.unifiedID
	}
	return cfg.Server
}

type unifiedIdentity struct{ protocol, server, account, tenant string }

type unifiedHub struct {
	config     GatewaySettings
	identities map[string]unifiedIdentity
	cancel     context.CancelFunc
	done       chan struct{}
	members    map[string]*session // Manager.mu
	serveErr   error               // read after done closes

	mu        sync.RWMutex
	online    map[string]*unifiedPeer
	snapshots map[string]func(string, uint16) bool
}

type unifiedPeer struct {
	ctx     context.Context
	dial    socks5.ContextDialer
	allowed func(string, uint16) bool
	pending sync.WaitGroup
}

// Keep the listener and owner reservations across retries, but publish a fresh
// peer only after each successful login and resource discovery.
func (s *session) joinUnified(cfg *Config) error {
	u := cfg.unified
	if strings.TrimSpace(cfg.Username) == "" || strings.TrimSpace(cfg.unifiedOwner()) == "" {
		return errors.New("统一 SOCKS5 网关需要有效的连接标识和账号")
	}
	if err := u.validate(); err != nil {
		return err
	}
	m := s.manager
	m.mu.Lock()
	defer m.mu.Unlock()
	h := m.unified
	if h == nil {
		ln, err := net.Listen("tcp", u.Listen)
		if err != nil {
			return err
		}
		ctx, cancel := context.WithCancel(context.Background())
		h = &unifiedHub{
			config:     GatewaySettings{Listen: u.Listen, Routes: maps.Clone(u.Routes)},
			identities: map[string]unifiedIdentity{},
			snapshots:  map[string]func(string, uint16) bool{},
			cancel:     cancel, done: make(chan struct{}),
			members: map[string]*session{}, online: map[string]*unifiedPeer{},
		}
		m.unified = h
		go func() {
			defer close(h.done)
			h.serveErr = socks5.ServeTCP(ctx, ln, h)
		}()
	}
	if h.config.Listen != u.Listen || !maps.Equal(h.config.Routes, u.Routes) {
		return errors.New("统一入口冲突，请核对监听地址和冲突归属表")
	}
	id := cfg.unifiedOwner()
	identity := unifiedIdentity{cfg.Protocol, cfg.Server, cfg.Username, cfg.ATrustDomain}
	if old, ok := h.identities[id]; ok && old != identity {
		return errors.New("统一入口连接标识已绑定其他网关、协议、账号或认证域，请设置不同的 network.unified_id")
	}
	if h.members[id] != nil && h.members[id] != s {
		return errors.New("统一入口连接标识重复，请设置不同的 network.unified_id")
	}
	h.identities[id] = identity
	h.members[id] = s
	s.hub = h
	return nil
}

func (h *unifiedHub) publish(ctx context.Context, id string, d socks5.ContextDialer, allowed func(string, uint16) bool) func() {
	return h.publishWithScope(ctx, id, d, allowed, allowed)
}

func (h *unifiedHub) publishWithScope(ctx context.Context, id string, d socks5.ContextDialer, allowed, scope func(string, uint16) bool) func() {
	ctx, cancel := context.WithCancel(ctx)
	peer := &unifiedPeer{ctx: ctx, dial: d, allowed: allowed}
	h.mu.Lock()
	h.online[id] = peer
	// Keep the last advertised scope during outages. It can block a conflict,
	// but never grant access to an offline connection.
	h.snapshots[id] = scope
	h.mu.Unlock()
	return func() {
		h.mu.Lock()
		if h.online[id] == peer {
			delete(h.online, id)
		}
		h.mu.Unlock()
		cancel()
		peer.pending.Wait()
	}
}

func (h *unifiedHub) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := unifiedTarget(address)
	if err != nil || network != "tcp" {
		return nil, socks5.ErrDenied
	}
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))
	owner := h.config.Routes[target]
	h.mu.RLock()
	reason := "offline"
	if owner == "" {
		reason = "unmatched"
		for id, match := range h.snapshots {
			if !match(host, port) {
				continue
			}
			if owner != "" {
				owner = ""
				reason = "conflict"
				break
			}
			owner = id
			reason = "offline"
		}
	}
	peer := h.online[owner]
	if peer == nil {
		var logCtx context.Context
		for _, p := range h.online {
			logCtx = p.ctx
			break
		}
		h.mu.RUnlock()
		diagnostic.Printf(logCtx, "unified.reject reason=%s", reason)
		return nil, socks5.ErrDenied
	}
	peer.pending.Add(1)
	h.mu.RUnlock()
	defer peer.pending.Done()
	if peer.ctx.Err() != nil || !peer.allowed(host, port) {
		diagnostic.Printf(peer.ctx, "unified.reject reason=policy")
		return nil, socks5.ErrDenied
	}
	dialCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(peer.ctx, cancel)
	defer stop()
	conn, err := peer.dial.DialContext(dialCtx, "tcp", target)
	if err != nil {
		diagnostic.Printf(peer.ctx, "unified.reject reason=gateway result=%s", diagnostic.Result(err))
		return nil, err
	}
	if peer.ctx.Err() != nil || dialCtx.Err() != nil {
		conn.Close()
		return nil, socks5.ErrDenied
	}
	return &unifiedConn{conn, context.AfterFunc(peer.ctx, func() { conn.Close() })}, nil
}

type unifiedConn struct {
	net.Conn
	stop func() bool
}

func (c *unifiedConn) Close() error { c.stop(); return c.Conn.Close() }
func (c *unifiedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Close()
}
