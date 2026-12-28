package client

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"uneasyconnect/internal/atrust"
	diag "uneasyconnect/internal/diagnostic"
)

type keepaliveTimer struct {
	ticks    <-chan time.Time
	cancel   func()
	request  func(context.Context) error
	spa      *atrust.Client
	spaTicks <-chan time.Time
}

// Only protocols with a periodic check need a session-loop timer.
// EasyConnect manages its own command, data and TimeQuery connections.
func newKeepaliveTimer(c vpnClient) keepaliveTimer {
	periodic, ok := c.(interface{ KeepAlive(context.Context) error })
	if !ok {
		return keepaliveTimer{} // nil ticks disable the select case.
	}
	k := keepaliveTimer{request: periodic.KeepAlive}
	if ac, ok := c.(*atrust.Client); ok {
		k.spa, k.spaTicks = ac, ac.SPATicks()
		if macSessionState != nil {
			k.ticks, k.cancel = resumeTicks(macSessionState)
			return k
		}
	}
	t := time.NewTicker(time.Minute)
	k.ticks, k.cancel = t.C, t.Stop
	return k
}

func (k *keepaliveTimer) stop() {
	if k.cancel != nil {
		k.cancel()
	}
	*k = keepaliveTimer{}
}

// When both timers fire together, process revocations and line changes
// before sending UDP. KnockSPA discards a tick if the schedule changed.
func (k *keepaliveTimer) checkSPA(ctx context.Context, out io.Writer) error {
	tick := k.spaTicks
	select {
	case <-k.ticks:
		if err := k.check(ctx, out); err != nil {
			return err
		}
	default:
	}
	if k.spa != nil {
		k.spa.KnockSPA(ctx, tick)
	}
	return nil
}

func (k *keepaliveTimer) check(ctx context.Context, out io.Writer) error {
	start := time.Now()
	err := k.request(ctx)
	elapsed := time.Since(start).Milliseconds()
	diag.Printf(ctx, "keepalive elapsed_ms=%d result=%s", elapsed, diag.Result(err))
	if err == nil {
		if k.spa != nil {
			k.spaTicks = k.spa.SPATicks()
		}
		fmt.Fprintln(out, "VPN session keepalive succeeded")
	}
	return err
}

var macSessionState func() (locked, known bool)

type resumeState struct {
	lastCheck time.Time
	lastPoll  time.Time
	locked    bool
}

func (s *resumeState) due(now time.Time, locked, known bool) bool {
	unlocked := s.locked && known && !locked
	if known {
		s.locked = locked
	}
	// On macOS monotonic time can stop while sleeping. Compare wall clocks
	// for the wake event, but keep the regular heartbeat on monotonic time.
	woke := now.Unix()-s.lastPoll.Unix() > 5
	s.lastPoll = now
	if unlocked || woke && !s.locked || now.Sub(s.lastCheck) >= time.Minute {
		s.lastCheck = now
		return true
	}
	return false
}

func resumeTicks(read func() (bool, bool)) (<-chan time.Time, func()) {
	out := make(chan time.Time, 1)
	stop := make(chan struct{})
	go func() {
		locked, _ := read()
		now := time.Now()
		state := resumeState{lastCheck: now, lastPoll: now, locked: locked}
		t := time.NewTicker(2 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				locked, known := read()
				now = time.Now()
				if state.due(now, locked, known) {
					select {
					case out <- now:
					default:
					}
				}
			}
		}
	}()
	return out, func() { close(stop) }
}

// Each access mode supplies only its active channels. Cleanup remains with
// the owner of each listener, tunnel or timer and runs before the next retry.
type onlineEvents struct {
	hub                                     *unifiedHub
	hosts, link, session, listener, network <-chan error
	notices                                 <-chan string
	initialNotice                           string
}

func waitOnline(ctx context.Context, out io.Writer, k *keepaliveTimer, e onlineEvents) error {
	var unifiedDone <-chan struct{}
	if e.hub != nil {
		unifiedDone = e.hub.done
	}
	for {
		var err error
		select {
		case <-ctx.Done():
			return nil
		case <-unifiedDone:
			return &stopReconnectError{fmt.Errorf("统一 SOCKS5 网关监听停止: %w", e.hub.serveErr)}
		case err = <-e.hosts:
			return &stopReconnectError{err}
		case err = <-e.link:
			return err
		case err = <-e.network:
			return fmt.Errorf("VPN data channel closed: %w", err)
		case err = <-e.listener:
			return err
		case err = <-e.session:
			return err
		case message := <-e.notices:
			fmt.Fprintln(out, message)
			RouteNotice(ctx, strings.TrimSpace(e.initialNotice+"\n"+message))
		case <-k.spaTicks:
			err = k.checkSPA(ctx, out)
		case <-k.ticks:
			err = k.check(ctx, out)
		}
		if err != nil {
			if e.network != nil {
				return fmt.Errorf("VPN keepalive: %w", err)
			}
			return err
		}
	}
}
