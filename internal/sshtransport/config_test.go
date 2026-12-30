package sshtransport

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"uneasyconnect/internal/config"
)

func TestRecursiveJump(t *testing.T) {
	home := t.TempDir()
	base := filepath.Join(home, ".ssh")
	if err := os.Mkdir(base, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(name, s string) {
		if err := os.WriteFile(filepath.Join(base, name), []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("config", `Include hosts-*
Host other
 ProxyCommand arbitrary
Host * !edge
 User default
 Port 2233
`)
	write("hosts-office", `Host office
 HostName db.internal
 ProxyJump deploy@relay:2222
 User ignored
 IdentityFile "~/private keys/office"
Host relay
 HostName relay.internal
 ProxyJump edge
Host edge
 HostName example.com
 Port 1022
 User entry
`)
	p, err := resolve(config.SSHOptions{Host: "office", Username: "final", Password: "only-final", Port: "22"}, home, "current")
	if err != nil {
		t.Fatal(err)
	}
	if len(p.hops) != 3 {
		t.Fatal("wrong hop count")
	}
	for i, addr := range []string{"example.com:1022", "relay.internal:2222", "db.internal:22"} {
		h := p.hops[i]
		if h.address() != addr || h.username != []string{"entry", "deploy", "final"}[i] || (h.password != "") != (i == 2) {
			t.Fatal("incorrect per-hop configuration", i)
		}
	}
	h := p.hops[2]
	if file, e := h.file(home, h.identities[0]); e != nil || file != filepath.Join(home, "private keys", "office") {
		t.Fatal(file, e)
	}
}
func TestUnsupportedSSHConfig(t *testing.T) {
	file := filepath.Join(t.TempDir(), "config")
	for _, tc := range []struct{ body, want string }{
		{"Host exit\n ProxyCommand secret-command", "ProxyCommand"},
		{"Host exit\n ProxyJump node\nHost node\n ProxyCommand secret-command", "ProxyCommand"},
		{"Match exec secret-command", "Match"},
		{"Host exit\n ProxyJump node\nHost node\n ProxyJump exit", "循环"},
		{"StrictHostKeyChecking no", "StrictHostKeyChecking"},
		{"ForwardAgent yes", "ForwardAgent"},
		{"LocalCommand secret-command", "LocalCommand"},
	} {
		if err := os.WriteFile(file, []byte(tc.body), 0600); err != nil {
			t.Fatal(err)
		}
		_, err := resolve(config.SSHOptions{Host: "exit", ConfigFile: file}, "", "tester")
		if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "secret-command") {
			t.Fatal(tc.want, err)
		}
		if strings.Contains(err.Error(), "建议使用 ProxyJump 代替。") != (tc.want == "ProxyCommand") {
			t.Fatal("unexpected ProxyJump guidance", err)
		}
	}
}
