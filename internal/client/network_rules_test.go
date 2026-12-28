package client

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"uneasyconnect/internal/socks5"
)

func TestNetworkSettingsMigration(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "network.yaml")
	legacy := filepath.Join(dir, "socks.yaml")
	old := "listen: 127.0.0.1:1088\nroutes: {'git.example:443': lab, '10.1.0.2:80': office}\n"
	if err := os.WriteFile(legacy, []byte(old), 0600); err != nil {
		t.Fatal(err)
	}
	g, err := LoadGatewaySettings(path)
	if err != nil || g.Listen != "127.0.0.1:1088" || g.Routes["git.example:443"] != "lab" || g.Routes["10.1.0.2:80"] != "office" {
		t.Fatal(g, err)
	}
	b, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(b), "socks:") || !strings.Contains(string(b), "port: 443") {
		t.Fatal(string(b), err)
	}
	stale, err := LoadGatewaySettings(path)
	if err != nil {
		t.Fatal(err)
	}
	g.Routes["10.2.0.0/16"] = "研发"
	g.Routes["*.corp.example"] = "lab"
	if err := g.Save(path); err != nil {
		t.Fatal(err)
	}
	if err := stale.Save(path); err == nil {
		t.Fatal("overwrote concurrent changes")
	}
	cur, err := LoadGatewaySettings(path)
	if err != nil || !maps.Equal(g.Routes, cur.Routes) {
		t.Fatal(cur, err)
	}
	if b, err := os.ReadFile(legacy); err != nil || string(b) != old {
		t.Fatal("changed legacy settings")
	}
	if err := os.WriteFile(path, []byte("socks: {bad: true}"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadGatewaySettings(path); err == nil {
		t.Fatal("invalid settings fell back to legacy")
	}
}

func TestNetworkRulesValidation(t *testing.T) {
	for _, s := range []string{
		"null",
		"routes: [{target: foo, port: 0, profile: a}]",
		"routes: [{target: foo, port: null, profile: a}]",
		"routes: [{target: foo, port: 443.5, profile: a}]",
		"routes: [{target: foo, port: 65536, profile: a}]",
		"routes: [{target: '10.0.0.0/33', profile: a}]",
		"routes: [{target: '::1', profile: a}]",
		"routes: [{target: '10.1.1.300', profile: a}]",
		"routes: [{target: '*example.com', profile: a}]",
		"routes: [{target: '*.example.com'}]",
		"routes: [{target: example.com, profile: a, prot: 443}]",
		"routes: [{target: 10.1.2.3, profile: a},{target: 10.1.2.3/32, profile: b}]",
		"routes: [{target: 10.1.2.3/16, profile: a},{target: 10.1.0.0/16, profile: b}]",
		"routes: [{target: Foo., profile: a},{target: foo, profile: b}]",
		"socks: {listen: '0.0.0.0:1080'}", "routes: []\n---\n{}",
	} {
		if _, err := LoadGatewaySettings(writeConfig(t, s)); err == nil {
			t.Errorf("accepted %s", s)
		}
	}
}

func TestNetworkRulePriority(t *testing.T) {
	g, err := LoadGatewaySettings(writeConfig(t, `routes:
  - {target: 10.0.0.0/8, profile: a}
  - {target: 10.20.0.1/16, profile: b}
  - {target: 10.20.0.0/16, port: 443, profile: c}
  - {target: 10.20.0.2/32, profile: a}
  - {target: "*.Example.", profile: a}
  - {target: "*.corp.example", profile: b}
  - {target: git.corp.example, profile: c}
  - {target: git.corp.example, port: 443, profile: a}
`))
	if err != nil || g.Listen != DefaultGatewayListen {
		t.Fatal(g, err)
	}
	for _, tc := range []struct {
		host  string
		port  uint16
		owner string
	}{
		{"10.20.0.1", 80, "b"}, {"10.20.0.1", 443, "c"}, {"10.20.0.2", 443, "a"},
		{"10.21.0.1", 443, "a"}, {"11.0.0.1", 80, ""}, {"example", 80, ""},
		{"corp.example", 80, "a"}, {"www.db.corp.example", 443, "b"},
		{"git.corp.example", 80, "c"}, {"git.corp.example", 443, "a"},
	} {
		if got := g.ownerFor(tc.host, tc.port); got != tc.owner {
			t.Errorf("%+v: got %q", tc, got)
		}
	}
	h := &unifiedHub{config: g, online: map[string]*unifiedPeer{}, snapshots: map[string]unifiedRank{}}
	a, b := new(mockGateway), new(mockGateway)
	defer h.publish(t.Context(), "a", a, func(string, uint16) bool { return true })()
	defer h.publish(t.Context(), "b", b, func(_ string, p uint16) bool { return p == 80 })()
	for _, addr := range []string{"10.20.0.1:22", "10.20.0.1:443", "git.corp.example:80"} {
		if _, err := h.DialContext(t.Context(), "tcp", addr); !errors.Is(err, socks5.ErrDenied) {
			t.Fatal(addr, err)
		}
	}
	c, err := h.DialContext(t.Context(), "tcp", "10.20.0.1:80")
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if a.calls.Load() != 0 || b.calls.Load() != 1 {
		t.Fatal("unexpected fallback")
	}
}

func TestNetworkRulesSnapshot(t *testing.T) {
	path := writeConfig(t, "routes: [{target: 10.0.0.0/8, profile: shared}]")
	m := &Manager{GatewaySettingsPath: path}
	t.Setenv("UE_OWNER", "shared")
	cfg, err := loadConfig(writeConfig(t, minimalConfig+"  unified_id: {env: UE_OWNER}\n"))
	if err != nil || cfg.unifiedOwner() != "shared" {
		t.Fatal(cfg.unifiedOwner(), err)
	}
	s := testSession(t, m, "first")
	if err := s.configureNetwork(&cfg); err != nil || cfg.Exclude != "" {
		t.Fatal(err, cfg.Exclude)
	}
	peer := testSession(t, m, "second")
	b := Config{Mode: "unified_socks", unifiedID: "shared"}
	if err := peer.configureNetwork(&b); SessionConflictMessage(err) == "" {
		t.Fatal("accepted ambiguous profile")
	}
	b.unifiedID = "other"
	if err := os.WriteFile(path, []byte("routes: []"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := peer.configureNetwork(&b); SessionConflictMessage(err) == "" {
		t.Fatal("accepted stale rules")
	}
	s.release()
	if err := peer.configureNetwork(&b); err != nil {
		t.Fatal(err)
	}
}
