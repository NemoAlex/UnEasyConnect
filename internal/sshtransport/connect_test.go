package sshtransport

import (
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestConnectAttempts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := hop{settings: settings{attempts: 3, connectTimeout: 4 * time.Second}}
		for _, tc := range []struct {
			name    string
			limit   time.Duration
			failure error
			calls   int
			elapsed time.Duration
		}{
			{"retry", 10 * time.Second, &ssh.OpenChannelError{Reason: ssh.ConnectionFailed}, 3, 2 * time.Second},
			{"denied", 10 * time.Second, &ssh.OpenChannelError{Reason: ssh.Prohibited}, 1, 0},
			{"canceled while waiting", 500 * time.Millisecond, io.EOF, 1, 500 * time.Millisecond},
		} {
			start := time.Now()
			ctx, cancel := context.WithTimeout(t.Context(), tc.limit)
			calls := 0
			err := (Plan{}).connectHop(ctx, &Client{}, h, func(ctx context.Context, _, _ string) (net.Conn, error) {
				calls++
				deadline, _ := ctx.Deadline()
				if deadline.Sub(time.Now()) != min(tc.limit, h.connectTimeout) {
					t.Fatalf("%s: incorrect deadline %s", tc.name, time.Until(deadline))
				}
				return nil, tc.failure
			})
			cancel()
			if err == nil || calls != tc.calls || time.Since(start) != tc.elapsed {
				t.Errorf("%s: %v after %d calls in %s", tc.name, err, calls, time.Since(start))
			}
		}
	})
}

func TestConnectTimeoutIncludesHandshake(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := hop{fingerprint: "test", settings: settings{attempts: 3, connectTimeout: 4 * time.Second}}
		left, right := net.Pipe()
		defer right.Close()
		start := time.Now()
		calls := 0
		err := (Plan{}).connectHop(t.Context(), &Client{}, h, func(context.Context, string, string) (net.Conn, error) {
			calls++
			return left, nil
		})
		if !errors.Is(err, context.DeadlineExceeded) || calls != 1 || time.Since(start) != h.connectTimeout {
			t.Fatalf("expected a single time-limited handshake, got %v after %d calls", err, calls)
		}
	})
}

type keepalivePeer struct {
	t       *testing.T
	probes  atomic.Int32
	release chan struct{}
}

func (p *keepalivePeer) SendRequest(name string, reply bool, _ []byte) (bool, []byte, error) {
	if name != "keepalive@openssh.com" || !reply {
		p.t.Error("invalid probe")
	}
	p.probes.Add(1)
	<-p.release
	return false, nil, nil
}

func TestKeepaliveIdleAndUnresponsive(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		left, right := net.Pipe()
		defer right.Close()
		c := &Client{first: left, done: make(chan struct{})}
		defer close(c.done)
		a := &activityConn{Conn: left, start: time.Now()}
		go io.Copy(io.Discard, a)
		peer := &keepalivePeer{t: t, release: make(chan struct{})}
		defer close(peer.release)
		go c.keepalive(a, peer, 10*time.Second, 2)
		send := func() {
			if _, err := right.Write([]byte{1}); err != nil {
				t.Fatal("connection closed too early", err)
			}
			synctest.Wait()
		}
		check := func(after time.Duration, want int) {
			t.Helper()
			time.Sleep(after)
			synctest.Wait()
			if got := int(peer.probes.Load()); got != want {
				t.Fatalf("got %d probes after %s, want %d", got, time.Since(a.start), want)
			}
		}
		check(8*time.Second, 0)
		send()
		check(9*time.Second, 0)
		check(time.Second, 1)
		// A negative reply and ordinary inbound data both prove liveness.
		send()
		peer.release <- struct{}{}
		check(10*time.Second, 2)
		check(10*time.Second, 2)
		send()
		check(29*time.Second, 2)
		if err := right.SetWriteDeadline(time.Now().Add(time.Hour)); err != nil {
			t.Fatal("did not reset timeout on inbound data", err)
		}
		check(time.Second, 2)
		if _, err := right.Write([]byte{1}); err == nil {
			t.Error("silent hop did not close the connection")
		}
	})
}
