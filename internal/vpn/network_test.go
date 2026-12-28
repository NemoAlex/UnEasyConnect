package vpn

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"uneasyconnect/internal/protocol"
)

// netTun hands packets to Read on an unbuffered channel. A final ACK or
// datagram must be able to leave the stack even after an upstream error.
func TestDrainDeviceAfterWriteFailure(t *testing.T) {
	local, peer := net.Pipe()
	defer peer.Close()
	defer local.Close()
	if err := local.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	n, err := New(&protocol.Tunnel{IP: netip.MustParseAddr("192.0.2.8"), PacketConn: local}, nil)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := n.DialContext(t.Context(), "udp", "10.20.0.1:53")
	if err != nil {
		n.Close()
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("first")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-n.Errors():
	case <-time.After(2 * time.Second):
		t.Fatal("missing tunnel write error")
	}
	done := make(chan error, 1)
	go func() {
		_, err := conn.Write([]byte("last"))
		conn.Close()
		n.Close()
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("device stopped draining after tunnel write error")
	}
}
