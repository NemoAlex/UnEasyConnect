package client

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

const commonSSHConfig = `Host *
 ServerAliveInterval 30
 UseKeychain yes
 HostkeyAlgorithms +ssh-rsa
 PubkeyAcceptedAlgorithms +ssh-rsa
 IgnoreUnknown UseKeychain
 ControlPath "~/private path/%r@%h:%p"
 SendEnv LANG LC_*
 SetEnv PRIVATE=hidden-value
Host unused
 ProxyCommand unused-command
`

func TestSSHConfigDebugLogin(t *testing.T) {
	port, pin, _ := sshEcho(t, nil)
	file := writeConfig(t, commonSSHConfig+fmt.Sprintf(`Host office
 HostName 127.0.0.1
 User tester
 Port %d
 PreferredAuthentications password
 IdentityFile nonexistent
`, port))
	path := writeConfig(t, fmt.Sprintf(`vpn: {protocol: ssh, server: office, password: pass}
connection:
  ssh: {config_file: '%s', fingerprint: '%s'}
network: {mode: socks, routes: {mode: manual, include: ['10.3.0.7']}}
`, file, pin))
	logFile := filepath.Join(t.TempDir(), "debug.log")
	if err := Run(t.Context(), []string{"debug", "login", "-config", path, "-debug-log", logFile}, io.Discard); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	log := strings.ToLower(string(data))
	for _, name := range []string{"usekeychain", "controlpath"} {
		if strings.Count(log, name) != 1 {
			t.Errorf("expected one diagnostic for %s: %s", name, log)
		}
	}
	for _, secret := range []string{"private path", "hidden-value", "unused-command", "sendenv", "setenv", strings.ToLower(file)} {
		if strings.Contains(log, secret) {
			t.Error("unexpected value or silent directive in diagnostics")
		}
	}
}

func TestSSHConfig(t *testing.T) {
	base := minimalConfig + "connection:\n  transport: ssh\n"
	for _, bad := range []string{"", "  ssh: {host: -V}", "  ssh: {host: example}\n  use_proxy: true", "  ssh: {host: test}\n  proxy_url: socks5://localhost:1234"} {
		if _, err := loadConfig(writeConfig(t, base+bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	path := writeConfig(t, base+"  ssh: {host: test, config_file: config}")
	cfg, err := loadConfig(path)
	if err != nil || cfg.Outbound != "ssh" || cfg.SSH.ConfigFile != filepath.Join(filepath.Dir(path), "config") {
		t.Fatal(err)
	}
	if _, err = loadConfig(writeConfig(t, base+"  ssh: {host: test, executable: ssh}")); err == nil || !strings.Contains(err.Error(), "executable") {
		t.Fatalf("legacy executable: %v", err)
	}
}

func TestSSHHostKeyFailureBeforeAuth(t *testing.T) {
	var auth atomic.Int32
	port, _, _ := sshEchoWithAuth(t, nil, func(string) { auth.Add(1) })
	address := fmt.Sprintf("127.0.0.1:%d", port)
	ed, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		key  any
		want string
	}{
		{ed, "与 known_hosts 不匹配"},
		{&ec.PublicKey, "未提供与 known_hosts 记录匹配的主机公钥类型"},
	} {
		key, err := ssh.NewPublicKey(tc.key)
		if err != nil {
			t.Fatal(err)
		}
		opts := SSHOptions{
			Host: "127.0.0.1", Port: fmt.Sprint(port), ConfigFile: writeConfig(t, "ConnectionAttempts 3\n"),
			KnownHostsFile: writeConfig(t, knownhosts.Line([]string{address}, key)+"\n"),
		}
		cfg := Config{Protocol: "ssh", Mode: "login", Timeout: "5s", SSH: opts, connectionState: connectionState{Username: "tester", Password: "pass"}}
		err = runSSH(t.Context(), &cfg, "", io.Discard, false, func() {})
		if err == nil || !strings.Contains(err.Error(), tc.want) || retrySession(err) || auth.Load() != 0 {
			t.Fatalf("expected %s before authentication, got %v, auth attempts %d", tc.want, err, auth.Load())
		}
	}
}

func TestBuiltinSSHJumpProbe(t *testing.T) {
	relayAlive := make(chan struct{})
	confirmAlive := sync.OnceFunc(func() { close(relayAlive) })
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Keep the forwarded connection idle until the intermediate hop
		// has sent a real SSH keepalive request.
		select {
		case <-relayAlive:
		case <-r.Context().Done():
			return
		case <-time.After(4 * time.Second):
			t.Error("missing SSH keepalive on relay")
			return
		}
		fmt.Fprintf(w, "<Auth><TwfID>session-1</TwfID><RSA_ENCRYPT_KEY>%s</RSA_ENCRYPT_KEY></Auth>", strings.Repeat("F", 256))
	}))
	defer gateway.Close()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	server := &ssh.ServerConfig{NoClientAuth: true}
	server.AddHostKey(signer)
	// Go normally negotiates ECDSA ahead of Ed25519. Only the first
	// hop has a trusted ECDSA key, the other two have trusted Ed25519.
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecSigner, err := ssh.NewSignerFromKey(ec)
	if err != nil {
		t.Fatal(err)
	}
	server.AddHostKey(ecSigner)
	var hops, active atomic.Int32
	var dropped atomic.Bool
	go func() {
		for {
			conn, e := ln.Accept()
			if e != nil {
				return
			}
			active.Add(1)
			go func() {
				defer active.Add(-1)
				defer conn.Close()
				if !dropped.Swap(true) {
					return
				}
				sc, chans, reqs, e := ssh.NewServerConn(conn, server)
				if e != nil {
					return
				}
				defer sc.Close()
				go func() {
					for req := range reqs {
						if req.Type == "keepalive@openssh.com" && req.WantReply && sc.User() == "relay" {
							confirmAlive()
						}
						req.Reply(false, nil)
					}
				}()
				for ch := range chans {
					var dest struct {
						Host       string
						Port       uint32
						Origin     string
						OriginPort uint32
					}
					if ch.ChannelType() != "direct-tcpip" || ssh.Unmarshal(ch.ExtraData(), &dest) != nil {
						return
					}
					target := net.JoinHostPort(dest.Host, fmt.Sprint(dest.Port))
					if dest.Host == "exit.invalid" || dest.Host == "relay.invalid" {
						target = ln.Addr().String()
					}
					if target != ln.Addr().String() && target != gateway.Listener.Addr().String() {
						return
					}
					peer, e := net.Dial("tcp", target)
					if e != nil {
						return
					}
					defer peer.Close()
					stream, requests, e := ch.Accept()
					if e != nil {
						return
					}
					hops.Add(1)
					go ssh.DiscardRequests(requests)
					go func() { io.Copy(stream, peer); stream.Close() }()
					io.Copy(peer, stream)
					return
				}
			}()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	var known strings.Builder
	for _, host := range []string{"127.0.0.1", "relay.invalid", "exit.invalid"} {
		address := fmt.Sprintf("[%s]:%d", host, port)
		key := signer.PublicKey()
		if host == "127.0.0.1" {
			key = ecSigner.PublicKey()
		} else if host == "relay.invalid" {
			address = knownhosts.HashHostname(address)
		}
		fmt.Fprintf(&known, "%s %s %s\n", address, key.Type(), base64.StdEncoding.EncodeToString(key.Marshal()))
	}
	hosts := writeConfig(t, known.String())
	t.Setenv("PATH", "")

	file := writeConfig(t, `Host relay-test
 User relay
 ServerAliveInterval 1
`+commonSSHConfig+fmt.Sprintf(`Host exit-test
 HostName exit.invalid
 ProxyJump jump-test,relay-test
Host relay-test
 HostName relay.invalid
Host *
 HostName 127.0.0.1
 Port %d
 BatchMode yes
 IdentityFile none
 UserKnownHostsFile "%s"
 IdentityAgent none
`, port, hosts))
	opts := SSHOptions{Host: "exit-test", ConfigFile: file}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cfg := Config{SSH: opts, Outbound: "ssh", Protocol: "easyconnect", Mode: "probe", Server: gateway.URL, Timeout: "5s", Insecure: true}
	attempts := 0
	err = superviseSessions(ctx, true, io.Discard, func(ctx context.Context, reconnecting bool, ready func()) error {
		attempts++
		if attempts > 2 {
			return fmt.Errorf("unexpected retry")
		}
		return runSSH(ctx, &cfg, "", io.Discard, reconnecting, ready)
	}, func(context.Context, time.Duration) error { return nil }, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 100 && active.Load() != 0; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if cfg.Proxy != "" {
		t.Fatal("temporary SSH listener persisted across attempts")
	}
	if attempts != 2 || hops.Load() != 3 || active.Load() != 0 {
		t.Fatalf("forwarded %d, active %d", hops.Load(), active.Load())
	}
}

func TestSSHExamples(t *testing.T) {
	cfg, err := loadConfig("../../configs/ssh.example.yaml")
	if err != nil || cfg.Protocol != "ssh" || !cfg.sshRules.allowed("db.example", 3306) {
		t.Fatal(err)
	}
	t.Setenv("UPSTREAM_SECRET", "separate-secret")
	cfg, err = loadConfig(writeConfig(t, minimalConfig+`connection:
  transport: ssh
  ssh:
    host: bastion
    port: 2222
    username: deploy
    password: {env: UPSTREAM_SECRET}
`))
	if err != nil || cfg.SSH.Port != "2222" || cfg.SSH.Password != "separate-secret" || cfg.Password != "secret#test" || cfg.SSH.Username == cfg.Username {
		t.Fatal("separate SSH credentials", err)
	}
}
