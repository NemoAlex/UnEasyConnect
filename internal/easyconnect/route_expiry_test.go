package easyconnect

import (
	"errors"
	"net/netip"
	"testing"
	"time"
)

func TestRouteGrantExpiry(t *testing.T) {
	p, err := parsePolicy([]byte(`<Resource><Rcs><Rc type="1" proto="0" host="*.example" port="443~443"/></Rcs></Resource>`))
	if err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("10.4.1.2")
	packet := make([]byte, 28)
	packet[0], packet[3], packet[9], packet[22], packet[23] = 0x45, 28, 6, 1, 187
	copy(packet[16:], ip.AsSlice())
	p.SetRouteHandler(func(netip.Addr) error {
		done := make(chan struct{})
		go func() { p.Allow(packet); close(done) }()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("route handler blocked packet readers")
		}
		return nil
	})
	for _, v := range []struct {
		host string
		ttl  uint32
	}{{"a.example", 1}, {"b.example", 20}, {"a.example", 3}} {
		if err = p.Learn(v.host, ip, v.ttl); err != nil {
			t.Fatal(err)
		}
	}
	if !p.Allow(packet) || len(p.grants[ip]) != 2 {
		t.Fatal("missing or duplicate grant")
	}
	now := time.Now()
	p.ExpireRoutes(now.Add(5*time.Second), func(netip.Addr) error { t.Fatal("deleted shared grant"); return nil })
	if len(p.grants[ip]) != 1 {
		t.Fatal("expired grant not pruned")
	}
	for i := 0; i < 2; i++ {
		calls := 0
		p.ExpireRoutes(now.Add(time.Minute), func(dst netip.Addr) error {
			calls++
			if dst != ip {
				t.Fatal(dst)
			}
			if i == 0 {
				return errors.New("retry")
			}
			return nil
		})
		if calls != 1 {
			t.Fatalf("cleanup %d: %d attempts", i, calls)
		}
	}
	if p.Allow(packet) || len(p.grants) > 0 {
		t.Fatal("expired grant survived removal")
	}
}
