package sshtransport

import (
	"crypto/ed25519"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func TestSSHKnownHostNegotiation(t *testing.T) {
	newKey := func() ssh.PublicKey {
		t.Helper()
		pub, _, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		key, err := ssh.NewPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	stored, changed := newKey(), newKey()
	remote := &net.TCPAddr{} // As seen through a direct-tcpip channel.
	h := hop{host: "db.example", port: "22", known: filepath.Join(t.TempDir(), "known_hosts")}
	entry := knownhosts.Line([]string{h.address()}, stored)
	for _, tc := range []struct {
		name, content  string
		key            ssh.PublicKey
		wantAlgorithms []string
		wantErr        string
	}{
		{"match", entry, stored, []string{ssh.KeyAlgoED25519}, ""},
		{"changed", entry, changed, []string{ssh.KeyAlgoED25519}, "不匹配"},
		{"revoked", entry + "\n@revoked " + entry, stored, []string{ssh.KeyAlgoED25519}, "已被撤销"},
		{"CA", "@cert-authority " + entry, changed, nil, "不匹配"},
		{"different port", knownhosts.Line([]string{"db.example:2222"}, stored), changed, nil, "未知"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(h.known, []byte(tc.content+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			approved := ""
			if tc.wantErr != "未知" {
				// A previously approved fingerprint must not mask a conflict.
				approved = ssh.FingerprintSHA256(tc.key)
			}
			cfg, err := h.hostKeyConfig("", approved, remote)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(cfg.HostKeyAlgorithms, tc.wantAlgorithms) {
				t.Fatal(cfg.HostKeyAlgorithms)
			}
			err = cfg.HostKeyCallback(h.address(), remote, tc.key)
			var unknown *UnknownKey
			if (err == nil) != (tc.wantErr == "") || err != nil && !strings.Contains(err.Error(), tc.wantErr) ||
				errors.As(err, &unknown) != (tc.wantErr == "未知") {
				t.Errorf("unexpected verification result %v", err)
			}
		})
	}
}
