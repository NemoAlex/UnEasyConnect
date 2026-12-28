package systemtun

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/checksum"
)

func TestSharedTUNHalfOpenShutdown(t *testing.T) {
	up, other := net.Pipe()
	defer other.Close()
	f, err := NewForwarder(func(context.Context, string, string) (net.Conn, error) {
		return up, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// Issue a SYN without acknowledging the SYN-ACK.
	var p [40]byte
	p[0], p[3], p[8], p[9], p[32], p[33] = 0x45, 40, 64, 6, 0x50, 2
	copy(p[12:], []byte{192, 0, 2, 8, 10, 20, 0, 1})
	binary.BigEndian.PutUint16(p[20:], 40001)
	binary.BigEndian.PutUint16(p[22:], 443)
	binary.BigEndian.PutUint16(p[10:], ^checksum.Checksum(p[:20], 0))
	binary.BigEndian.PutUint16(p[36:], ^checksum.Checksum(p[12:], 6+20))
	if err := f.WritePacket(p[:]); err != nil {
		t.Fatal(err)
	}
	select {
	case reply := <-f.output:
		if len(reply) < 40 || reply[33]&0x12 != 0x12 {
			t.Fatal("expected SYN-ACK")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no SYN-ACK")
	}
	done := make(chan error, 1)
	go func() { done <- f.Close() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("shutdown blocked on missing ACK")
	}
}
