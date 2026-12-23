package vpn

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"

	"uneasyconnect/internal/easyconnect"
)

func TestStreamDialShortCircuitsTCP(t *testing.T) {
	local, remote := net.Pipe()
	defer remote.Close()
	defer local.Close()
	tunnel := &easyconnect.Tunnel{IP: netip.MustParseAddr("172.20.0.5"), PacketConn: local}
	tunnel.StreamDial = func(_ context.Context, network, address string) (net.Conn, error) {
		if network != "tcp" || address != "git.example:80" {
			t.Fatalf("dial %s %s", network, address)
		}
		left, right := net.Pipe()
		right.Close()
		return left, nil
	}
	n, err := New(tunnel, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	conn, err := n.DialContext(context.Background(), "tcp", "git.example:80")
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
}

func TestStreamDialDeclineUsesResolver(t *testing.T) {
	local, remote := net.Pipe()
	defer remote.Close()
	defer local.Close()
	tunnel := &easyconnect.Tunnel{IP: netip.MustParseAddr("172.20.0.5"), PacketConn: local}
	tunnel.StreamDial = func(context.Context, string, string) (net.Conn, error) {
		return nil, easyconnect.ErrStreamUnhandled
	}
	n, err := New(tunnel, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	_, err = n.DialContext(context.Background(), "tcp", "missing.test:80")
	if err == nil || errors.Is(err, easyconnect.ErrStreamUnhandled) {
		t.Fatal(err)
	}
}
