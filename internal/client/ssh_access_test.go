package client

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"uneasyconnect/internal/protocol"
	"uneasyconnect/internal/socks5"
	"uneasyconnect/internal/sshtransport"
	"uneasyconnect/internal/systemtun"
	"uneasyconnect/internal/vpn"
)

// No outbound network access. Accept only the two advertised TCP destinations
// and echo bytes directly inside each SSH channel.
func sshEcho(t *testing.T, calls *atomic.Int32) (port int, pin, keyFile string) {
	t.Helper()
	return sshEchoWithAuth(t, calls, func(string) {})
}

func sshEchoWithAuth(t *testing.T, calls *atomic.Int32, record func(string)) (port int, pin, keyFile string) {
	t.Helper()
	_, hostKey, _ := ed25519.GenerateKey(nil)
	signer, err := ssh.NewSignerFromKey(hostKey)
	if err != nil {
		t.Fatal(err)
	}
	_, key, _ := ed25519.GenerateKey(nil)
	keySigner, _ := ssh.NewSignerFromKey(key)
	block, err := ssh.MarshalPrivateKeyWithPassphrase(key, "test", []byte("unlock"))
	if err != nil {
		t.Fatal(err)
	}
	keyFile = writeConfig(t, string(pem.EncodeToMemory(block)))
	server := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			record("password")
			if c.User() == "tester" && string(password) == "pass" {
				return nil, nil
			}
			return nil, errors.New("bad password")
		},
		PublicKeyCallback: func(c ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			record("publickey")
			if c.User() == "tester" && bytes.Equal(k.Marshal(), keySigner.PublicKey().Marshal()) {
				return nil, nil
			}
			return nil, errors.New("bad key")
		},
	}
	server.AddHostKey(signer)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			raw, e := ln.Accept()
			if e != nil {
				return
			}
			go func() {
				defer raw.Close()
				conn, channels, reqs, e := ssh.NewServerConn(raw, server)
				if e != nil {
					return
				}
				defer conn.Close()
				go ssh.DiscardRequests(reqs)
				for ch := range channels {
					// Count attempts before checking the target. A server rejection
					// must not hide a client-side authorization failure.
					if calls != nil {
						calls.Add(1)
					}
					var d struct {
						Host   string
						Port   uint32
						Source string
						From   uint32
					}
					if ch.ChannelType() != "direct-tcpip" || ssh.Unmarshal(ch.ExtraData(), &d) != nil ||
						(d.Host != "db.lab.invalid" && d.Host != "10.3.0.7") || d.Port != 443 {
						ch.Reject(ssh.Prohibited, "unexpected target")
						continue
					}
					stream, requests, e := ch.Accept()
					if e != nil {
						return
					}
					go ssh.DiscardRequests(requests)
					go func() { defer stream.Close(); io.Copy(stream, stream) }()
				}
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, ssh.FingerprintSHA256(signer.PublicKey()), keyFile
}

func TestSSHAuthenticationPolicy(t *testing.T) {
	methods := make(chan string, 32)
	port, pin, key := sshEchoWithAuth(t, nil, func(method string) { methods <- method })
	for _, tc := range []struct {
		name, policy, password, want string
		success                      bool
	}{
		{"password first", "PreferredAuthentications password,publickey", "pass", "password", true},
		{"key first", "PreferredAuthentications publickey,password", "pass", "publickey", true},
		{"allowed fallback", "PreferredAuthentications password,publickey", "wrong", "password,publickey", true},
		{"password disabled", "PasswordAuthentication no", "pass", "publickey", true},
		{"key disabled", "PubkeyAuthentication no", "wrong", "password", false},
		{"password only", "PreferredAuthentications password", "wrong", "password", false},
		{"key only", "PreferredAuthentications publickey", "pass", "publickey", true},
		{"neither", "PubkeyAuthentication no\n PasswordAuthentication no", "pass", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file := writeConfig(t, fmt.Sprintf("Host lab\n HostName 127.0.0.1\n Port %d\n IdentityAgent none\n ConnectionAttempts 3\n %s\n", port, tc.policy))
			opts := SSHOptions{Host: "lab", ConfigFile: file, Fingerprint: pin, IdentityFile: key, Passphrase: "unlock"}
			cfg := Config{Protocol: "ssh", Mode: "login", Timeout: "5s", SSH: opts, connectionState: connectionState{Username: "tester", Password: tc.password}}
			err := runSSH(t.Context(), &cfg, "", io.Discard, false, func() {})
			if (err == nil) != tc.success {
				t.Errorf("unexpected authentication result: %v", err)
			}
			var got []string
			for len(methods) > 0 {
				got = append(got, <-methods)
			}
			if strings.Join(got, ",") != tc.want {
				t.Errorf("server received %v, want %s", got, tc.want)
			}
		})
	}
}

func TestSSHStandalone(t *testing.T) {
	var calls atomic.Int32
	port, pin, key := sshEcho(t, &calls)
	t.Setenv("PATH", "")
	t.Setenv("UEC_TEST_SSH_PASSWORD", "pass")
	conf := writeConfig(t, commonSSHConfig+fmt.Sprintf("Host office\n HostName 127.0.0.1\n User tester\n Port %d\n IdentityFile none\n IdentityAgent none\n", port))
	for _, mode := range []string{"socks", "unified_socks", "tun", "domain-only"} {
		t.Run(mode, func(t *testing.T) {
			routes := "'*.lab.invalid:443', '10.3.0.0/16:443'"
			if mode == "domain-only" {
				mode = "tun"
				routes = "'*.lab.invalid:443'"
			}
			password := ", password: {env: UEC_TEST_SSH_PASSWORD}"
			opts := ""
			if mode == "unified_socks" {
				password = ""
				opts = fmt.Sprintf(", identity_file: '%s', passphrase: unlock", key)
			}
			path := writeConfig(t, fmt.Sprintf(`vpn: {protocol: ssh, server: office%s}
connection:
  reconnect: false
  ssh: {config_file: '%s', fingerprint: '%s'%s}
network:
  mode: %s
  socks_listen: '127.0.0.1:0'
  routes: {mode: manual, include: [%s], exclude: [10.3.0.9]}
`, password, conf, pin, opts, mode, routes))
			link := new(sharedTestLink)
			m := &Manager{GatewaySettingsPath: writeConfig(t, "socks: {listen: '"+unifiedAddress(t)+"'}\n")}
			m.AcquireTUN = func(context.Context) (systemtun.Backend, func(), error) { return link.open, func() {}, nil }
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			ready := make(chan string, 1)
			done := make(chan error, 1)
			go func() {
				done <- m.Connect(ctx, path, io.Discard, func(ok bool, addr string) {
					if ok {
						ready <- addr
					}
				})
			}()
			var listen string
			select {
			case listen = <-ready:
			case err := <-done:
				t.Fatalf("not ready: %v", err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			var d socks5.ContextDialer
			host := "db.lab.invalid"
			if mode == "tun" {
				if link.opens != 1 {
					t.Fatal("TUN not installed")
				}
				host = sharedLookup(t, link, host).String()
				stack, err := vpn.New(&protocol.Tunnel{IP: link.ip, PacketConn: forwardPackets{link.transport}}, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer stack.Close()
				d = stack
				if _, err := m.tun.dial(ctx, "udp", host+":443"); !errors.Is(err, socks5.ErrDenied) {
					t.Fatal(err)
				}
			} else {
				proxy, err := socks5.New("socks5h://"+listen, 3*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				d = proxy
			}
			destinations := []string{host + ":443"}
			if strings.Contains(routes, "10.3") {
				destinations = append(destinations, "10.3.0.7:443")
			}
			for _, address := range destinations {
				c, err := d.DialContext(ctx, "tcp", address)
				if err != nil {
					t.Fatal(address, err)
				}
				defer c.Close()
				c.SetDeadline(time.Now().Add(3 * time.Second))
				if _, err = c.Write([]byte("ping")); err != nil {
					t.Fatal(err)
				}
				var reply [4]byte
				if _, err = io.ReadFull(c, reply[:]); err != nil || string(reply[:]) != "ping" {
					t.Fatal(reply, err)
				}
			}
			before := calls.Load()
			if c, err := d.DialContext(ctx, "tcp", host+":80"); err == nil {
				c.Close()
				t.Fatal("unlisted port allowed")
			}
			if calls.Load() != before {
				t.Fatal("unlisted port reached SSH server")
			}
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("shutdown stalled")
			}
		})
	}
}

func TestSSHPolicy(t *testing.T) {
	path := writeConfig(t, `vpn: {protocol: ssh, server: jump}
network:
 mode: tun
 routes:
  mode: manual
  include: ['10.0.0.0/8:22','*.lab.invalid:443','example.org']
  exclude: ['10.7.0.0/16']
 hosts: {app.lab.invalid: 10.2.0.9, blocked.lab.invalid: 10.7.1.2}
`)
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	for address, ok := range map[string]bool{
		"10.3.0.2:22": true, "10.3.0.2:23": false, "10.7.2.2:22": false,
		"app.lab.invalid:443": false, "app.lab.invalid:22": true, "blocked.lab.invalid:22": false,
		"test.lab.invalid:443": true, "lab.invalid:443": false, "example.org:80": true, "a.example.org:80": false,
	} {
		h, p, e := unifiedTarget(address)
		if e != nil || cfg.sshRules.allowed(h, p) != ok {
			t.Error(address, e)
		}
	}
}

func TestSSHHostTrustAndDeadline(t *testing.T) {
	port, pin, _ := sshEcho(t, nil)
	conf := writeConfig(t, fmt.Sprintf("Host lab\n HostName 127.0.0.1\n Port %d\n IdentityFile none\n IdentityAgent none\n", port))
	opts := SSHOptions{Host: "lab", ConfigFile: conf, Username: "tester", Password: "pass", KnownHostsFile: writeConfig(t, "")}
	dial := func() (*sshtransport.Client, error) {
		plan, e := sshtransport.Resolve(opts)
		if e != nil {
			t.Fatal(e)
		}
		return plan.Connect(t.Context(), &net.Dialer{}, 3*time.Second)
	}
	if _, err := dial(); err == nil || !strings.Contains(err.Error(), pin) || retrySession(err) {
		t.Fatal("unknown key", err)
	}
	opts.Fingerprint = pin + "x"
	if _, err := dial(); err == nil || !strings.Contains(err.Error(), "指纹") || retrySession(err) {
		t.Fatal("wrong key", err)
	}
	opts.Fingerprint = pin
	opts.Password = "wrong-password"
	if _, err := dial(); err == nil || strings.Contains(err.Error(), opts.Password) || retrySession(err) {
		t.Fatal("wrong password", err)
	}
	opts.Password = "pass"
	c, err := dial()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	conn, err := c.DialContext(t.Context(), "tcp", "db.lab.invalid:443")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	var buf [2]byte
	var timeout net.Error
	if _, err = conn.Read(buf[:]); !errors.As(err, &timeout) || !timeout.Timeout() {
		t.Fatal(err)
	}
	other, err := c.DialContext(t.Context(), "tcp", "10.3.0.7:443")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	for _, s := range []net.Conn{conn, other} {
		if err = s.SetDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err = s.Write([]byte("ok")); err != nil {
			t.Fatal(err)
		}
		if _, err = io.ReadFull(s, buf[:]); err != nil || string(buf[:]) != "ok" {
			t.Fatal(err)
		}
	}
}

type sshTrustUI struct{ prompts []CertificateRequest }

func (ui *sshTrustUI) ConfirmCertificates(_ context.Context, _ string, r CertificateRequest) []int {
	ui.prompts = append(ui.prompts, r)
	return []int{0}
}
func (ui *sshTrustUI) CertificateSaved(string, ProfileFile) { panic("unexpected TLS change") }

func TestSSHTrustScopedToConnection(t *testing.T) {
	port, pin, _ := sshEcho(t, nil)
	ui := new(sshTrustUI)
	m := &Manager{CertificateUI: ui}
	s := testSession(t, m, "ssh-test")
	opts := SSHOptions{Host: "lab", ConfigFile: writeConfig(t, fmt.Sprintf("Host lab\n HostName 127.0.0.1\n Port %d\n IdentityFile none\n IdentityAgent none\n", port)), KnownHostsFile: writeConfig(t, "")}
	cfg := Config{Protocol: "ssh", Mode: "login", Timeout: "3s", SSH: opts, connectionState: connectionState{session: s, Username: "tester", Password: "pass"}}
	for _, retry := range []bool{false, true} {
		if err := runSSH(t.Context(), &cfg, "", io.Discard, retry, func() {}); err != nil {
			t.Fatal(err)
		}
	}
	if len(ui.prompts) != 1 || !ui.prompts[0].SSH || !strings.Contains(ui.prompts[0].Entries[0].Message, pin) {
		t.Fatal("expected one SSH key approval")
	}
	cfg.sshTrusted = nil
	if err := runSSH(t.Context(), &cfg, "", io.Discard, true, func() {}); err == nil || len(ui.prompts) != 1 {
		t.Fatal("unexpected automatic approval")
	}
}
