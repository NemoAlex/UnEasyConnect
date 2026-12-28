package main

import (
	"os"
	"strings"
	"testing"
	"time"

	"uneasyconnect/internal/client"
)

func TestExternalModeLabel(t *testing.T) {
	t.Setenv("UEC_REVIEW_MODE", "unified_socks")
	file := t.TempDir() + "/profile.yaml"
	if err := os.WriteFile(file, []byte("vpn: {protocol: atrust, server: 'https://vpn.example', username: demo, password: example}\nnetwork: {mode: {env: UEC_REVIEW_MODE}}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	f, err := client.OpenProfile(file)
	if err != nil {
		t.Fatal(err)
	}
	conn := new(connection)
	m := sessionState{sessions: map[string]*connection{file: conn}}
	event := client.ConnectionEvent{Path: file, Protocol: "atrust", Mode: "unified_socks", Ready: true, Listen: "127.0.0.1:17890"}
	if !m.applyEvent(conn, event, time.Now()) {
		t.Fatal("event dropped")
	}
	label := summarizeProfile(f).listLabel(conn)
	event.Ready = false
	if !m.applyEvent(conn, event, time.Now()) || conn.listen != "" || conn.state != "重连中" {
		t.Fatal("stale listener")
	}
	m.sessions[file] = new(connection)
	if m.applyEvent(conn, event, time.Now()) {
		t.Fatal("stale connection updated")
	}
	t.Logf("mode not available in the unresolved profile, label=%q", label)
	if !strings.Contains(label, "统一 SOCKS5 网关") {
		t.Error("runtime mode missing from UI event")
	}
}
