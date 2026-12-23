package atrust

import (
	"errors"
	"fmt"
	"testing"

	"uneasyconnect/internal/atrustref/client"
)

func TestL3ConnWriteDropsUnauthorizedResource(t *testing.T) {
	conn := &L3Conn{
		l3Tunnel: &L3Tunnel{closeCh: make(chan struct{})},
		closeCh:  make(chan struct{}),
		writePacket: func([]byte) error {
			return fmt.Errorf("10.0.0.1:81, [tcp]: %w", client.ErrResourceNotFound)
		},
	}

	n, err := conn.Write([]byte("packet"))
	if err != nil {
		t.Fatalf("unauthorized packet must not surface an error, got %v", err)
	}
	if n != len("packet") {
		t.Fatalf("expected n=%d, got %d", len("packet"), n)
	}
}

func TestL3ConnWritePropagatesOtherErrors(t *testing.T) {
	want := errors.New("boom")
	conn := &L3Conn{
		l3Tunnel: &L3Tunnel{closeCh: make(chan struct{})},
		closeCh:  make(chan struct{}),
		writePacket: func([]byte) error {
			return want
		},
	}

	if _, err := conn.Write([]byte("packet")); !errors.Is(err, want) {
		t.Fatalf("expected %v, got %v", want, err)
	}
}
