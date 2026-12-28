package systemtun

import (
	"fmt"
	"net/netip"
	"testing"
)

func BenchmarkRoutes(b *testing.B) {
	for _, n := range []int{16, 256, 4096} {
		p := Plan{}
		for i := 0; i < n; i++ {
			p.Routes = append(p.Routes, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}), 32))
		}
		s := &Session{routes: newRouteIndex(p.Routes)}
		ip := netip.MustParseAddr("172.20.1.2")
		packet := make([]byte, 64)
		packet[0] = 0x45
		packet[3] = 64
		copy(packet[12:16], ip.AsSlice())
		copy(packet[16:20], p.Routes[n-1].Addr().AsSlice())
		b.Run(fmt.Sprintf("last/%d", n), func(b *testing.B) {
			for b.Loop() {
				if !s.allowPacket(packet, ip, p) {
					b.Fatal("expected match")
				}
			}
		})
		b.Run(fmt.Sprintf("normalize/%d", n), func(b *testing.B) {
			for b.Loop() {
				v, e := Normalize(p)
				if e != nil || len(v.Routes) != n {
					b.Fatal(e)
				}
			}
		})
	}
}

func TestRouteIndexNestedPinsAndGaps(t *testing.T) {
	p := Plan{}
	for _, s := range []string{"10.1.2.3/32", "10.0.0.0/8", "10.0.0.0/16", "192.0.2.4/32", "192.0.2.4/32", "192.0.2.8/30"} {
		p.Routes = append(p.Routes, netip.MustParsePrefix(s))
	}
	index := newRouteIndex(p.Routes)
	if len(index) != 3 || len(p.Routes) != 6 {
		t.Fatal(index)
	}
	for _, s := range []string{"9.255.255.255", "10.0.0.0", "10.1.2.4", "10.255.255.255", "11.0.0.0", "192.0.2.4", "192.0.2.5", "192.0.2.8", "192.0.2.11", "192.0.2.12"} {
		ip := netip.MustParseAddr(s)
		if index.contains(ip) != p.Contains(ip) {
			t.Error(ip)
		}
	}
}
