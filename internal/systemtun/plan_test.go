package systemtun

import (
	"net/netip"
	"testing"
)

func TestExcludeUnderlayWithoutLosingOtherHosts(t *testing.T) {
	ip := netip.MustParseAddr("10.0.0.3")
	p, err := Normalize(Plan{Routes: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/29")}, Exclude: []netip.Addr{ip}})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 8; i++ {
		addr := netip.AddrFrom4([4]byte{10, 0, 0, byte(i)})
		covered := false
		for _, r := range p.Routes {
			covered = covered || r.Contains(addr)
		}
		if covered == (addr == ip) {
			t.Fatalf("incorrect coverage for %v: %v", addr, p.Routes)
		}
	}
}
func TestPlanRejectsUnsafeInput(t *testing.T) {
	for _, prefix := range []string{"0.0.0.0/0", "127.0.0.0/8", "224.0.0.0/3", "::/0"} {
		if _, err := Normalize(Plan{Routes: []netip.Prefix{netip.MustParsePrefix(prefix)}}); err == nil {
			t.Fatal(prefix)
		}
	}
	_, err := Normalize(Plan{Routes: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, DNS: []netip.Addr{netip.MustParseAddr("10.1.0.1")}, Domains: []string{"example.com\nremove State:/Network"}})
	if err == nil {
		t.Fatal("scutil injection accepted")
	}
}
func TestDNSRoutesAndDedup(t *testing.T) {
	p, err := Normalize(Plan{Routes: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("10.1.2.3/32")}, DNS: []netip.Addr{netip.MustParseAddr("172.16.0.53")}, Domains: []string{"Internal.Example."}})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Routes) != 2 || p.Domains[0] != "internal.example" {
		t.Fatalf("bad normalized plan %+v", p)
	}
}

func TestReservedNetworksAreCarvedOut(t *testing.T) {
	p, err := Normalize(Plan{Routes: []netip.Prefix{netip.MustParsePrefix("124.0.0.0/6")}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		ip   string
		want bool
	}{
		{"124.0.0.1", true},
		{"125.255.255.254", true},
		{"126.0.0.1", true},
		{"127.0.0.1", false},
		{"127.255.255.254", false},
	} {
		ip := netip.MustParseAddr(tc.ip)
		got := false
		for _, r := range p.Routes {
			got = got || r.Contains(ip)
		}
		if got != tc.want {
			t.Fatalf("coverage for %s = %v, want %v (routes %v)", ip, got, tc.want, p.Routes)
		}
	}
	for _, r := range p.Routes {
		for _, reserved := range reservedPrefixes {
			if r.Overlaps(reserved) {
				t.Fatalf("route %s overlaps reserved %s", r, reserved)
			}
		}
	}
}

func TestFullyReservedRouteIsSkipped(t *testing.T) {
	p, err := Normalize(Plan{Routes: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8")}})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Routes) != 1 || p.Routes[0].String() != "10.0.0.0/8" {
		t.Fatalf("bad routes %v", p.Routes)
	}
}

func TestBypassNetworkSubtraction(t *testing.T) {
	p, err := Normalize(Plan{Routes: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}, Bypass: []netip.Prefix{netip.MustParsePrefix("10.0.0.64/26"), netip.MustParsePrefix("10.0.0.80/28")}})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 256; i++ {
		ip := netip.AddrFrom4([4]byte{10, 0, 0, byte(i)})
		got := false
		for _, r := range p.Routes {
			got = got || r.Contains(ip)
		}
		if got != (i < 64 || i >= 128) {
			t.Fatalf("incorrect coverage at %d", i)
		}
	}
	_, err = Normalize(Plan{Routes: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}, Bypass: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}})
	if err == nil {
		t.Fatal("accepted fully excluded plan")
	}
}
