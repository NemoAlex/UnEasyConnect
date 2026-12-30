package client

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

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

func TestBuiltinSSHJumpProbe(t *testing.T) {
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
				go ssh.DiscardRequests(reqs)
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
		fmt.Fprintf(&known, "[%s]:%d %s %s\n", host, port, signer.PublicKey().Type(), base64.StdEncoding.EncodeToString(signer.PublicKey().Marshal()))
	}
	hosts := writeConfig(t, known.String())
	t.Setenv("PATH", "")

	file := writeConfig(t, fmt.Sprintf(`Host exit-test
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
