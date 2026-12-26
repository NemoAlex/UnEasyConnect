package atrust

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"slices"
	"sync"
	"time"

	"uneasyconnect/internal/atrustref/log"
)

// One controller per advertised region. Probes and failovers are serialized,
// but ordinary dials only take a snapshot and never wait for a periodic probe.
type nodeRoute struct {
	group   NodeGroup
	gate    chan struct{}
	check   chan struct{}
	ranked  []measuredLine // only accessed by the holder of gate
	mu      sync.Mutex
	current nodeLine
	closed  bool
	streams map[*tcpTunnelConn]struct{}
}

func newNodeRoute(group NodeGroup) *nodeRoute {
	group.RouteStrategy = group.RouteStrategy.defaults()
	return &nodeRoute{group: group, gate: make(chan struct{}, 1), check: make(chan struct{}, 1)}
}

func (r *nodeRoute) requestCheck() {
	select {
	case r.check <- struct{}{}:
	default:
	}
}

func (r *nodeRoute) active() nodeLine {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.current
}

func (c *Client) route(group string) *nodeRoute {
	if r := c.routes[group]; r != nil {
		return r
	}
	return c.routes[c.MajorNodeGroup]
}

func (c *Client) initRoutes(ctx context.Context) error {
	ids := slices.Sorted(maps.Keys(c.NodeGroups))
	c.nodeTargets = nil
	c.routes = make(map[string]*nodeRoute, len(ids))
	for _, id := range ids {
		c.routes[id] = newNodeRoute(c.NodeGroups[id])
	}
	errs := make([]error, len(ids))
	targets := make([][]string, len(ids))
	parallel(ctx, len(ids), 4, func(i int) {
		r := c.routes[ids[i]]
		r.ranked, targets[i] = c.rankLines(ctx, r.group, 3)
		r.current, errs[i] = c.chooseLine(ctx, r.ranked, nil)
	})
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var firstErr error
	var certErrs []error
	for i, id := range ids {
		r := c.routes[id]
		c.nodeTargets = append(c.nodeTargets, targets[i]...)
		if errs[i] != nil {
			var cert *NodeTLSError
			if errors.As(errs[i], &cert) {
				certErrs = append(certErrs, errs[i])
				continue
			}
			if firstErr == nil || id == c.MajorNodeGroup {
				firstErr = errs[i]
			}
			continue
		}
		log.Printf("Selected aTrust tunnel line in group %s: %s", id, r.current.target)
		if c.routes[c.MajorNodeGroup] == nil {
			c.MajorNodeGroup = id
		}
	}
	if len(certErrs) > 0 {
		return errors.Join(certErrs...)
	}
	if r := c.route(c.MajorNodeGroup); r == nil || r.current.target == "" {
		if firstErr == nil {
			firstErr = errNoLine
		}
		return fmt.Errorf("no reachable node for IP request: %w", firstErr)
	}
	return nil
}

// NodeTargets is the initial DNS snapshot, including backup lines. Routing
// exclusions must not depend on a second, potentially different DNS answer.
func (c *Client) NodeTargets() []string { return slices.Clone(c.nodeTargets) }

// UpdateSPALines only changes the candidate addresses of existing groups.
// Resource grants, the major group, routing policy and TLS pins stay intact.
// The monitor tests a replacement before making it the active line.
func (c *Client) UpdateSPALines(groups map[string]NodeGroup) {
	for id, route := range c.routes {
		next := groups[id]
		route.mu.Lock()
		changed := !slices.Equal(route.group.WAN, next.WAN) || !slices.Equal(route.group.LAN, next.LAN)
		if changed {
			route.group.WAN, route.group.LAN = next.WAN, next.LAN
		}
		route.mu.Unlock()
		if changed {
			route.requestCheck()
		}
	}
}

func (c *Client) chooseLine(ctx context.Context, ranked []measuredLine, skip map[nodeLine]bool) (nodeLine, error) {
	var failure error
	var certErrs []error
	for _, m := range ranked {
		if ctx.Err() != nil {
			return nodeLine{}, ctx.Err()
		}
		if skip[m.nodeLine] {
			continue
		}
		err := m.err
		if err == nil {
			err = c.pingLine(ctx, m.nodeLine)
		}
		if err == nil {
			return m.nodeLine, nil
		}
		var cert *NodeTLSError
		if errors.As(err, &cert) {
			certErrs = append(certErrs, cert)
		}
		if failure == nil {
			failure = err
		}
	}
	// Only report untrusted nodes when no line in this group worked.
	if len(certErrs) > 0 {
		return nodeLine{}, errors.Join(certErrs...)
	}
	if failure == nil {
		failure = errNoLine
	}
	return nodeLine{}, failure
}

func (c *Client) switchLine(r *nodeRoute, next nodeLine) {
	r.mu.Lock()
	prev := r.current
	if prev == next {
		r.mu.Unlock()
		return
	}
	r.current = next
	var old map[*tcpTunnelConn]struct{}
	// disableTCPTunnel disables switching existing short tunnels only.
	if !r.group.RouteStrategy.ChangeCondition.DisableTCPTunnel {
		old, r.streams = r.streams, nil
	}
	r.mu.Unlock()
	log.Printf("aTrust tunnel line changed: %s -> %s", prev.target, next.target)
	c.l3TunnelMu.Lock()
	t := c.l3Tunnel
	c.l3TunnelMu.Unlock()
	if t != nil {
		t.evictStaleConns(r, next)
	}
	for conn := range old {
		_ = conn.Close()
	}
}

func (r *nodeRoute) close() {
	r.mu.Lock()
	r.closed = true
	old := r.streams
	r.streams = nil
	r.mu.Unlock()
	for conn := range old {
		_ = conn.Close()
	}
}

func (r *nodeRoute) track(line nodeLine, conn *tcpTunnelConn) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return net.ErrClosed
	}
	if r.current != line {
		return lineFailure(net.ErrClosed)
	}
	if r.streams == nil {
		r.streams = make(map[*tcpTunnelConn]struct{})
	}
	r.streams[conn] = struct{}{}
	conn.onClose = func() {
		r.mu.Lock()
		delete(r.streams, conn)
		r.mu.Unlock()
	}
	return nil
}

func (c *Client) monitorRoutes(interval time.Duration) {
	// Limit the number of groups doing DNS and latency checks at once.
	workers := make(chan struct{}, 4)
	for _, r := range c.routes {
		period := interval
		if period <= 0 {
			period = time.Duration(r.group.RouteStrategy.ChangeCondition.DetectionInterval) * time.Second
		}
		c.monitors.Go(func() {
			ctx := c.lifecycleCtx
			defer r.close()
			timer := time.NewTimer(period)
			defer timer.Stop()
			var lastCheck time.Time
			for {
				select {
				case <-ctx.Done():
					return
				case <-timer.C:
				case <-r.check:
					// Coalesce simultaneous failures from a burst of connections.
					if time.Since(lastCheck) < time.Second {
						continue
					}
				}
				select {
				case <-ctx.Done():
					return
				case workers <- struct{}{}:
				}
				c.refreshRoute(ctx, r)
				<-workers
				lastCheck = time.Now()
				timer.Reset(period)
			}
		})
	}
}

// Confirm sustained degradation before changing a live line. If all lines are
// degraded, keep a working connection rather than oscillating between them.
func (c *Client) refreshRoute(ctx context.Context, r *nodeRoute) {
	select {
	case r.gate <- struct{}{}:
	default:
		return
	}
	defer func() { <-r.gate }()
	r.mu.Lock()
	current, group := r.current, r.group
	r.mu.Unlock()
	ranked, _ := c.rankLines(ctx, group, 1)
	if ctx.Err() != nil {
		return
	}
	r.ranked = ranked
	policy := r.group.RouteStrategy.ChangeCondition
	limit := time.Duration(policy.Delay) * time.Millisecond
	idx := slices.IndexFunc(ranked, func(m measuredLine) bool { return m.nodeLine == current })
	if idx >= 0 {
		delay, err := ranked[idx].delay, ranked[idx].err
		for i := 0; ; i++ {
			if err == nil {
				err = c.pingLine(ctx, current)
			}
			if err == nil && delay <= limit {
				return
			}
			if i == policy.DetectionTimes {
				break
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(250 * time.Millisecond):
			}
			delay, err = c.measureLine(ctx, current, 1)
		}
		if err == nil {
			ranked = slices.DeleteFunc(slices.Clone(ranked), func(m measuredLine) bool { return m.delay > limit })
		}
	}
	next, err := c.chooseLine(ctx, ranked, map[nodeLine]bool{current: true})
	if err == nil && ctx.Err() == nil {
		c.switchLine(r, next)
	}
}

// Only transport and tunnel negotiation errors may change the route. A server
// denial (including a refused TCP destination) must reach the original caller.
type lineError struct{ err error }

func (e *lineError) Error() string { return e.err.Error() }
func (e *lineError) Unwrap() error { return e.err }
func lineFailure(err error) error  { return &lineError{err} }

func withNode[T any](ctx context.Context, c *Client, group string, dial func(nodeLine) (T, error)) (T, error) {
	var zero T
	r := c.route(group)
	if r == nil {
		return zero, fmt.Errorf("%w for group %q", errNoLine, group)
	}
	tried := make(map[nodeLine]bool)
	var certErrs []error
	for {
		if c.lifecycleCtx.Err() != nil {
			return zero, net.ErrClosed
		}
		if ctx.Err() != nil {
			return zero, ctx.Err()
		}
		line := r.active()
		if tried[line] || line.target == "" {
			r.requestCheck()
			return zero, errNoLine
		}
		tried[line] = true
		started := time.Now()
		result, err := dial(line)
		if err == nil && time.Since(started) > time.Duration(r.group.RouteStrategy.ChangeCondition.Delay)*time.Millisecond && r.active() == line {
			// A slow application handshake is a hint, not a reason to switch
			// without independent measurements of the gateway.
			r.requestCheck()
		}
		var failure *lineError
		if !errors.As(err, &failure) {
			return result, err
		}
		var cert *NodeTLSError
		if errors.As(err, &cert) {
			certErrs = append(certErrs, cert)
		}
		if ctx.Err() != nil {
			return zero, ctx.Err()
		}
		select {
		case <-c.lifecycleCtx.Done():
			return zero, net.ErrClosed
		case <-ctx.Done():
			return zero, ctx.Err()
		case r.gate <- struct{}{}:
		}
		if r.active() == line {
			next, nextErr := c.chooseLine(ctx, r.ranked, tried)
			if nextErr != nil {
				<-r.gate
				r.requestCheck()
				if errors.As(nextErr, &cert) {
					certErrs = append(certErrs, nextErr)
				}
				if len(certErrs) > 0 {
					return zero, errors.Join(certErrs...)
				}
				return zero, err
			}
			if ctx.Err() == nil && c.lifecycleCtx.Err() == nil {
				c.switchLine(r, next)
			}
		}
		<-r.gate
	}
}
