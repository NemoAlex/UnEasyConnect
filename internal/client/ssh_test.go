package client

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os/exec"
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
	path := writeConfig(t, base+"  ssh: {host: test, config_file: config, executable: missing-uec-ssh-test}")
	cfg, err := loadConfig(path)
	if err != nil || cfg.Outbound != "ssh" || cfg.SSH.ConfigFile != filepath.Join(filepath.Dir(path), "config") {
		t.Fatal(err)
	}
	err = connect(t.Context(), cfg, path, io.Discard, nil)
	if err == nil || !strings.Contains(err.Error(), "OpenSSH") || retrySession(err) {
		t.Fatalf("missing ssh: %v", err)
	}
}

// Run the actual OpenSSH client through a jump alias to a TLS probe. The test
// server accepts only two fixed loopback targets, never arbitrary forwarding.
func TestOpenSSHJumpProbe(t *testing.T) {
	if _, err := exec.LookPath("ssh"); err != nil {
		t.Skip("OpenSSH unavailable")
	}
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
	var block atomic.Bool
	greeted := make(chan struct{})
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
				if block.Swap(false) {
					select {
					case <-greeted:
					case <-time.After(2 * time.Second):
						return
					}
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
	file := writeConfig(t, fmt.Sprintf(`Host exit-test
 HostName exit.invalid
 ProxyJump jump-test,relay-test
Host relay-test
 HostName relay.invalid
Host *
 HostName 127.0.0.1
 Port %d
 BatchMode yes
 StrictHostKeyChecking no
 UserKnownHostsFile /dev/null
 IdentityAgent none
`, ln.Addr().(*net.TCPAddr).Port))
	opts := SSHOptions{Host: "exit-test", ConfigFile: file}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if hop, err := sshFirstHop(opts, ctx); err != nil || hop != "127.0.0.1" {
		t.Fatalf("first hop %s: %v", hop, err)
	}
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

	// Delay SSH authentication until the competing listener has successfully
	// answered a SOCKS greeting. Never hand that listener to the VPN client.
	block.Store(true)
	tries := 0
	err = retrySSHPort(ctx, func(addr string) error {
		tries++
		if tries == 1 {
			other, err := net.Listen("tcp4", addr)
			if err != nil {
				return err
			}
			defer other.Close()
			go func() {
				c, err := other.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				c.SetDeadline(time.Now().Add(time.Second))
				var hello [3]byte
				if _, err = io.ReadFull(c, hello[:]); err == nil && hello == [3]byte{5, 1, 0} {
					c.Write([]byte{5, 0})
					close(greeted)
				}
			}()
		}
		return sshForward(ctx, ctx, opts, addr, func(context.Context) error {
			if tries != 2 {
				return errors.New("accepted competing SOCKS listener")
			}
			return nil
		})
	})
	if err != nil || tries != 2 {
		t.Fatalf("SSH port collision: %d attempts, %v", tries, err)
	}
}

func TestSSHPortRetryLimit(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want int
	}{
		{errSSHPortBusy, 3}, {sshFailure("Permission denied"), 1}, {sshFailure("Host key verification failed"), 1}, {context.Canceled, 1},
	} {
		n := 0
		err := retrySSHPort(t.Context(), func(string) error { n++; return tc.err })
		if !errors.Is(err, tc.err) || n != tc.want {
			t.Fatalf("%v: got %d attempts, %v", tc.err, n, err)
		}
	}
}

func TestSSHForwardSignals(t *testing.T) {
	addr := "127.0.0.1:32123"
	if sshPortConflict("bind [127.0.0.1]:32124: Address already in use", addr) || sshPortConflict("bind [127.0.0.1]:32123: Permission denied", addr) {
		t.Fatal("unrelated bind error")
	}
	if !sshPortConflict("bind [127.0.0.1]:32123: Only one usage of each socket address is normally permitted.", addr) {
		t.Fatal("Windows port conflict")
	}
	log := newSSHLog(addr)
	log.Write([]byte("debug1: Connection to port 32124 forwarding to socks port 0 requested.\ndebug1: Connection to port 321"))
	select {
	case <-log.accepted:
		t.Fatal("wrong port")
	default:
	}
	log.Write([]byte("23 forwarding to socks port 0 requested.\r\n"))
	select {
	case <-log.accepted:
	default:
		t.Fatal("missed split event")
	}
}
