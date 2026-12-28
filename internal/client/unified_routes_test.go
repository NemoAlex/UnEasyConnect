package client

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"

	"uneasyconnect/internal/protocol"
	"uneasyconnect/internal/socks5"
)

func TestRoutesMigration(t *testing.T) {
	t.Setenv("UEC_INC", `["10.0.0.0/8"]`)
	old := strings.Replace(minimalConfig, "mode: tun", "mode: unified_socks", 1) + "  'tun_routes': {mode: manual, include: {env: UEC_INC}} # tun_routes\n  dns: {mode: auto, domains: [corp.example]}\n"
	for _, editor := range []bool{true, false} {
		path := writeConfig(t, old)
		if editor {
			file, err := OpenProfile(path)
			if err != nil || file.Sources["network.routes.include"].Env != "UEC_INC" {
				t.Fatal(err, file.Sources)
			}
		}
		cfg, err := loadConfig(path)
		if err != nil || cfg.Routes != "10.0.0.0/8" || cfg.DNSDomains != "corp.example" {
			t.Fatal(err, cfg.Routes, cfg.DNSDomains)
		}
		data, err := os.ReadFile(path)
		if err != nil || string(data) != strings.Replace(old, "'tun_routes'", "'routes'", 1) {
			t.Fatal(err, "unexpected migration")
		}
		file, err := OpenProfile(path)
		if err != nil || file.revision != cfg.revision {
			t.Fatal("stale revision", err)
		}
		if err = file.Save(path); err != nil {
			t.Fatal(err)
		}
	}
	conflict := old + "  routes: {mode: global}\n"
	path := writeConfig(t, conflict)
	if _, err := loadConfig(path); err == nil || !strings.Contains(err.Error(), "同时存在") {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != conflict {
		t.Fatal("overwrote conflicting keys")
	}
	path = writeConfig(t, old)
	if err := os.Chmod(path, 0400); err != nil {
		t.Fatal(err)
	}
	if cfg, err := loadConfig(path); err != nil || cfg.Routes != "10.0.0.0/8" {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != old {
		t.Fatal("overwrote read-only file")
	}
}

type routeNetwork struct {
	mockGateway
	queries int
	answers []string
	target  string
	pinned  netip.Addr
}

func (n *routeNetwork) LookupIPv4(context.Context, string) ([]string, error) {
	n.queries++
	return n.answers, nil
}
func (n *routeNetwork) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	n.target = address
	return n.mockGateway.DialContext(ctx, network, address)
}
func (n *routeNetwork) DialPinned(ctx context.Context, address string, ip netip.Addr) (net.Conn, error) {
	n.pinned = ip
	return n.DialContext(ctx, "tcp", address)
}

func TestUnifiedResolution(t *testing.T) {
	h := &unifiedHub{online: map[string]*unifiedPeer{}, snapshots: map[string]unifiedRank{}}
	grant := func(host string, p uint16) bool {
		return p == 443 && (strings.HasPrefix(host, "10.") || host == "grant.corp.example")
	}
	publish := func(id, domains string, n *routeNetwork) func() {
		rules, err := newUnifiedRules(&Config{Routes: "10.0.0.0/24", Exclude: "10.0.0.1", DNSDomains: domains, Hosts: map[string][]netip.Addr{}}, protocol.Resources{})
		if err != nil {
			t.Fatal(err)
		}
		rules.dns = true
		if id == "a" {
			rules.manual["alias.example"] = []netip.Addr{netip.MustParseAddr("10.0.0.7")}
		}
		return h.publishRanked(t.Context(), id, unifiedDialer{rules, n, grant}, func(string, uint16) bool { return true }, rules.rank(grant))
	}
	check := func(address string, ok bool) {
		t.Helper()
		c, err := h.DialContext(t.Context(), "tcp", address)
		if c != nil {
			c.Close()
		}
		if ok != (err == nil) || (!ok && !errors.Is(err, socks5.ErrDenied)) {
			t.Fatalf("%s: %v", address, err)
		}
	}
	a, b := &routeNetwork{answers: []string{"10.0.0.1", "10.1.0.2", "10.0.0.3"}}, &routeNetwork{answers: []string{"10.0.0.4"}}
	off := publish("a", "Corp.Example.", a)
	check("10.0.0.1:443", false)
	check("10.0.1.1:443", false)
	check("10.0.0.2:443", true)
	check("alias.example:443", true)
	check("alias.example:80", false)
	check("notcorp.example:443", false)
	if a.queries != 0 || a.target != "10.0.0.7:443" {
		t.Fatal(a.queries, a.target)
	}
	check("grant.corp.example:443", true)
	if a.pinned.String() != "10.0.0.3" || a.target != "grant.corp.example:443" {
		t.Fatal(a.pinned, a.target)
	}
	defer publish("b", "example", b)()
	check("app.corp.example:443", true)
	if a.queries != 2 || b.queries != 0 || a.target != "10.0.0.3:443" {
		t.Fatal(a.queries, b.queries, a.target)
	}
	check("corp.example:80", false)
	check("other.example:443", true)
	off()
	check("app.corp.example:443", false)
	if b.queries != 1 {
		t.Fatal("offline suffix leaked")
	}
	defer publish("a", "example", a)()
	check("app.example:443", false)
	if a.queries != 3 || b.queries != 1 {
		t.Fatal("ambiguous lookup")
	}
	h.config.Routes = map[string]string{"app.example:443": "b"}
	check("app.example:443", true)
	if b.queries != 2 {
		t.Fatal("explicit route")
	}
}
