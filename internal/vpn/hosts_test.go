package vpn

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"uneasyconnect/internal/protocol"
)

func TestStaticHostsPrecedenceAndFallback(t *testing.T) {
	calls := 0
	dns := func(_ context.Context, host string) ([]string, error) {
		calls++
		if host != "unknown.test" {
			t.Fatal(host)
		}
		return []string{"10.0.0.9"}, nil
	}
	server := map[string][]netip.Addr{"app.test": {netip.MustParseAddr("10.0.0.1")}, "multi.test": {netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("10.0.0.3")}}
	manual := map[string][]netip.Addr{"APP.TEST.": {netip.MustParseAddr("10.0.0.4")}}
	r, err := NewHostResolver(dns, nil, server, manual)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ host, ip string }{{"App.Test.", "10.0.0.4"}, {"multi.test", "10.0.0.2"}, {"multi.test", "10.0.0.3"}, {"multi.test", "10.0.0.2"}, {"unknown.test", "10.0.0.9"}} {
		ip, err := r.Lookup(context.Background(), tc.host)
		if err != nil || ip.String() != tc.ip {
			t.Fatalf("%s: %v %v", tc.host, ip, err)
		}
	}
	if calls != 1 {
		t.Fatalf("DNS calls: %d", calls)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := r.Lookup(ctx, "app.test"); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestMappedUDPWithoutDNS(t *testing.T) {
	local, remote := net.Pipe()
	defer remote.Close()
	tunnel := &protocol.Tunnel{IP: netip.MustParseAddr("172.20.0.5"), PacketConn: local}
	n, err := New(tunnel, nil, map[string][]netip.Addr{"app.internal": {netip.MustParseAddr("10.0.0.8")}})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	conn, err := n.DialContext(context.Background(), "udp", "APP.Internal.:1234")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err = conn.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	remote.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 1500)
	size, err := remote.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if size < 28 || buf[9] != 17 || net.IP(buf[16:20]).String() != "10.0.0.8" || string(buf[size-5:size]) != "hello" {
		t.Fatalf("unexpected packet: %x", buf[:size])
	}
}
