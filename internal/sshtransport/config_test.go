package sshtransport

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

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

func parseConfig(t *testing.T, body string) (Plan, error) {
	t.Helper()
	home := t.TempDir()
	file := filepath.Join(home, "config")
	if err := os.WriteFile(file, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	return resolve(config.SSHOptions{Host: "exit", ConfigFile: file, Password: "test"}, home, "tester")
}

func TestPerHopOptions(t *testing.T) {
	p, err := parseConfig(t, `Host exit
 ProxyJump edge
 ServerAliveInterval 0
 PasswordAuthentication no
 TCPKeepAlive no
Host edge
 ConnectTimeout 4
 PreferredAuthentications publickey
Host *
 ServerAliveInterval 1m30s
 ServerAliveCountMax 2
 ConnectTimeout 10s
 ConnectionAttempts 3
 TCPKeepAlive yes
 AddKeysToAgent confirm 1h
 UseKeychain yes
`)
	if err != nil {
		t.Fatal(err)
	}
	edge, exit := p.hops[0], p.hops[1]
	if edge.aliveInterval != 90*time.Second || edge.connectTimeout != 4*time.Second || edge.noTCPKeepAlive ||
		exit.aliveInterval != 0 || exit.connectTimeout != 10*time.Second || !exit.noTCPKeepAlive {
		t.Error("wrong per-hop timeout or keepalive settings")
	}
	for _, h := range p.hops {
		if h.attempts != 3 || h.aliveCount != 2 || h.password != "" || !slices.Equal(h.authOrder, []string{"publickey"}) {
			t.Error("unexpected retry or authorization settings")
		}
	}
	if !slices.Equal(p.IgnoredOptions, []string{"addkeystoagent", "usekeychain"}) {
		t.Error(p.IgnoredOptions)
	}
}

func TestSSHConfigCompatibility(t *testing.T) {
	p, err := parseConfig(t, `Host *
 IgnoreUnknown UseKeychain,AddKeysToAgent
 RequestTTY auto
 EscapeChar none
 EnableEscapeCommandline no
 StdinNull no
 SendEnv LANG LC_*
 SetEnv LABEL="secret value" PATH=test
 ObscureKeystrokeTiming yes
 LogLevel DEBUG3
 LogVerbose file.c:*,other.c:*
 SyslogFacility LOCAL0
 VisualHostKey yes
 FingerprintHash sha256
 HashKnownHosts yes
 StreamLocalBindMask 0177
 StreamLocalBindUnlink yes
 ForwardX11Timeout 1h
 ForwardX11Trusted yes
 XAuthLocation "/path with spaces"
 TunnelDevice any:any
 ControlMaster auto
 ControlPath private
 ControlPersist 10m
 Compression yes
 ForkAfterAuthentication yes
 IPQoS lowdelay throughput
 UseKeychain yes
 AddKeysToAgent ask
 HostKeyAlgorithms +ssh-rsa
 PubkeyAcceptedAlgorithms +ssh-rsa
 ForwardX11 no
 Tunnel no
 PermitLocalCommand no
 ProxyUseFdpass no
 EnableSSHKeysign no
 HostbasedAuthentication no
 KbdInteractiveAuthentication no
 GSSAPIAuthentication no
 GSSAPIDelegateCredentials no
 ClearAllForwardings no
 ExitOnForwardFailure no
 GatewayPorts no
 SessionType none
 UpdateHostKeys no
 NumberOfPasswordPrompts 1
`)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"controlmaster", "controlpath", "controlpersist", "compression", "forkafterauthentication", "ipqos", "usekeychain", "addkeystoagent"}
	if !slices.Equal(p.IgnoredOptions, want) {
		t.Error(p.IgnoredOptions)
	}
	h := p.hops[0]
	if h.aliveInterval != 30*time.Second || h.aliveCount != 3 || h.attempts != 1 || h.connectTimeout != 0 || h.noTCPKeepAlive {
		t.Error("default settings changed")
	}
}

func TestRejectUnsupportedValues(t *testing.T) {
	for _, line := range []string{
		"IgnoreUnknown *", "IgnoreUnknown ProxyCommand", "IgnoreUnknown UseKeychain,Match",
		"HostKeyAlgorithms -ssh-rsa", "PubkeyAcceptedAlgorithms ssh-rsa", "HostKeyAlgorithms +ssh-rsa,ssh-dss",
		"KexAlgorithms +unknown", "RevokedHostKeys private", "ForwardX11 yes", "Tunnel yes",
		"UpdateHostKeys yes", "SessionType subsystem", "PermitLocalCommand yes", "RefuseConnection yes",
		"NumberOfPasswordPrompts 0", "ConnectionAttempts 0", "ServerAliveCountMax -1", "ServerAliveInterval -1",
		"ServerAliveInterval 1ms", "ConnectTimeout 999999999w", "TCPKeepAlive maybe", "ConnectionAttempts 2147483648",
		"PasswordAuthentication maybe", "PubkeyAuthentication host-bound", "PreferredAuthentications publickey,unknown",
		"UseKeychain unknown", "SetEnv missing", "RequestTTY always", "UnknownOption value",
	} {
		_, err := parseConfig(t, "Host *\n "+line+"\n")
		if err == nil || !strings.Contains(err.Error(), strings.Fields(line)[0]) || !strings.Contains(err.Error(), ":2)") {
			t.Errorf("%s: got %v", line, err)
		}
	}
	for _, body := range []string{
		"PubkeyAuthentication no\nPasswordAuthentication no",
		"PreferredAuthentications password\nPasswordAuthentication no",
	} {
		if _, err := parseConfig(t, body); err == nil {
			t.Fatal("accepted an empty authentication policy")
		}
	}
}
