package vpn

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"uneasyconnect/internal/easyconnect"
	"uneasyconnect/internal/protocol"
)

func TestStreamUsesVPNDNSAndKeepsCheckedAddress(t *testing.T) {
	for _, useDNS := range []bool{false, true} {
		name := "rotating hosts"
		if useDNS {
			name = "VPN DNS"
		}
		t.Run(name, func(t *testing.T) {
			local, remote := net.Pipe()
			defer remote.Close()
			ip := netip.MustParseAddr("10.2.2.2")
			other := netip.MustParseAddr("10.3.3.3")
			tunnel := &protocol.Tunnel{IP: netip.MustParseAddr("172.20.0.5"), PacketConn: local}
			checked := make(chan netip.Addr, 1)
			tunnel.StreamDial = func(ctx context.Context, host string, port int, mapped bool, lookup func() (netip.Addr, error)) (net.Conn, error) {
				got, err := lookup()
				if err != nil {
					return nil, err
				}
				checked <- got
				return nil, easyconnect.ErrStreamUnhandled
			}
			var hosts map[string][]netip.Addr
			if !useDNS {
				hosts = map[string][]netip.Addr{"git.example": {ip, other}}
			}
			n, err := New(tunnel, nil, hosts)
			if err != nil {
				t.Fatal(err)
			}
			defer n.Close()
			calls := 0
			n.resolver.dns = func(context.Context, string) ([]string, error) {
				calls++
				if calls > 1 {
					return []string{other.String()}, nil
				}
				return []string{ip.String()}, nil
			}
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() { _, err := n.DialContext(ctx, "tcp", "git.example:80"); done <- err }()
			remote.SetReadDeadline(time.Now().Add(3 * time.Second))
			buf := make([]byte, 1500)
			size, err := remote.Read(buf)
			cancel()
			if dialErr := <-done; !errors.Is(dialErr, context.Canceled) {
				t.Fatal(dialErr)
			}
			if err != nil || size < 40 || buf[9] != 6 || net.IP(buf[16:20]).String() != ip.String() {
				t.Fatalf("unexpected packet %x %v", buf[:size], err)
			}
			select {
			case got := <-checked:
				if got != ip {
					t.Fatal(got)
				}
			default:
				t.Fatal("stream dialer skipped")
			}
			if useDNS && calls != 1 || !useDNS && calls != 0 {
				t.Fatalf("DNS calls %d", calls)
			}
		})
	}
}
