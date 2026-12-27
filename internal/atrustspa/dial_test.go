package atrustspa

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

// A blocked or failed write on one IP must not freeze an unrelated node
// or consume its throttle window. All network operations below are synthetic.
func TestSPAConcurrentKnocks(t *testing.T) {
	const a, b = "192.0.2.1:1441", "192.0.2.2:1441"
	started := make(chan struct{})
	failed := errors.New("UDP write failed")
	var once sync.Once
	base := func(ctx context.Context, network, address string) (net.Conn, error) {
		if network != "udp" {
			return nil, errors.New("unexpected TCP")
		}
		if address == a {
			once.Do(func() { close(started); <-ctx.Done() })
			return nil, failed
		}
		if address != b {
			return nil, errors.New("unexpected address")
		}
		return discardPacket{}, nil
	}
	d, err := New("vpn.example:443", "AbC1-xyZ2-XpQr", "device", base)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- d.KnockContext(ctx, a) }()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("first destination never started")
	}
	other, stop := context.WithTimeout(t.Context(), time.Second)
	defer stop()
	second := make(chan error, 1)
	go func() { second <- d.KnockContext(other, b) }()
	select {
	case err := <-second:
		if err != nil {
			t.Fatal(err)
		}
	case <-other.Done():
		t.Fatal("unrelated line waited")
	}
	pending, abandon := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer abandon()
	if err := d.KnockContext(pending, a); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("same destination did not wait", err)
	}
	cancel()
	if err := <-done; !errors.Is(err, failed) {
		t.Fatal(err)
	}
	if err := d.KnockContext(t.Context(), a); !errors.Is(err, failed) {
		t.Fatal("failed write throttled retry", err)
	}
	first := d.current.Load().knocks[b]
	if err := d.KnockContext(other, b); err != nil || d.current.Load().knocks[b] != first {
		t.Fatal("duplicate knock within throttle window", err)
	}
	first.until = time.Now().Add(-time.Second)
	if err := d.KnockContext(other, b); err != nil || d.current.Load().knocks[b] == first {
		t.Fatal("throttle did not expire", err)
	}
}

type discardPacket struct{ net.Conn }

func (discardPacket) Write(p []byte) (int, error)      { return len(p), nil }
func (discardPacket) Close() error                     { return nil }
func (discardPacket) SetWriteDeadline(time.Time) error { return nil }
