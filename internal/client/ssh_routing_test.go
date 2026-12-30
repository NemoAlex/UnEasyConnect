package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"uneasyconnect/internal/protocol"
	"uneasyconnect/internal/socks5"
	"uneasyconnect/internal/systemtun"
	"uneasyconnect/internal/vpn"
)

func TestSSHMappingBeforeDNS(t *testing.T) {
	cfg, err := loadConfig(writeConfig(t, `vpn: {protocol: ssh, server: lab}
network:
  mode: unified_socks
  routes: {mode: manual, include: ["10.3.0.0/16:443"], exclude: [10.3.0.9]}
  hosts: {blocked.example: 10.3.0.9, allowed.example: 10.3.0.7, outside.example: 10.4.0.1}
`))
	if err != nil {
		t.Fatal(err)
	}
	r := cfg.sshRules
	dns := unifiedRules{dns: true, domains: []string{"example"}}
	scopes := map[string]unifiedRank{"ssh": r.rank, "vpn": dns.rank(func(string, uint16) bool { return false })}
	backend := new(mockGateway)
	access := sshAccess{r, backend}
	for _, tc := range []struct {
		host  string
		port  uint16
		owner string
		rank  int
		allow bool
	}{
		{"blocked.example", 443, "ssh", hostRank - 1, false},
		{"outside.example", 443, "ssh", hostRank - 1, false},
		{"allowed.example", 80, "ssh", hostRank - 1, false},
		{"allowed.example", 443, "ssh", hostRank, true},
		{"unmapped.example", 443, "vpn", 0, false},
	} {
		id, _ := selectRoute(GatewaySettings{}, tc.host, tc.port, scopes, func(rank unifiedRank) int { return rank(tc.host, tc.port) })
		if got := r.rank(tc.host, tc.port); id != tc.owner || got != tc.rank || r.allowed(tc.host, tc.port) != tc.allow {
			t.Errorf("%s:%d owner=%q rank=%d allowed=%t", tc.host, tc.port, id, got, r.allowed(tc.host, tc.port))
		}
		if !tc.allow {
			conn, err := access.DialContext(t.Context(), "tcp", fmt.Sprintf("%s:%d", tc.host, tc.port))
			if conn != nil {
				conn.Close()
			}
			if !errors.Is(err, socks5.ErrDenied) || backend.calls.Load() != 0 {
				t.Errorf("%s:%d unauthorized dial: %v", tc.host, tc.port, err)
			}
		}
	}
}

// Exercise the real shared listener and the OS-facing side of a simulated
// TUN, including DNS aliases. All three servers are loopback fixtures.
func TestSSHSharedMappingOwnership(t *testing.T) {
	var primary, secondary, gateway atomic.Int32
	portA, pinA, _ := sshEcho(t, &primary)
	portB, pinB, _ := sshEcho(t, &secondary)
	portal := unifiedGateway(t, "blocked", &gateway)
	conf := writeConfig(t, "Host lab\n HostName 127.0.0.1\n IdentityFile none\n IdentityAgent none\n")
	for _, mode := range []string{"unified_socks", "tun"} {
		t.Run(mode, func(t *testing.T) {
			listen := unifiedAddress(t)
			m := &Manager{GatewaySettingsPath: writeConfig(t, fmt.Sprintf(`socks: {listen: '%s'}
routes:
  - {target: pinned.example, profile: primary}
  - {target: forced.example, profile: primary}
`, listen))}
			link := new(sharedTestLink)
			m.AcquireTUN = func(context.Context) (systemtun.Backend, func(), error) { return link.open, func() {}, nil }
			start := func(profile string) func() {
				t.Helper()
				path := writeConfig(t, profile)
				ctx, cancel := context.WithCancel(t.Context())
				ready, done := make(chan struct{}), make(chan error, 1)
				go func() {
					done <- m.Connect(ctx, path, io.Discard, func(ok bool, _ string) {
						if ok {
							close(ready)
						}
					})
				}()
				select {
				case <-ready:
				case err := <-done:
					cancel()
					t.Fatalf("startup: %v", err)
				case <-time.After(10 * time.Second):
					cancel()
					t.Fatal("startup timed out")
				}
				stop := sync.OnceFunc(func() {
					cancel()
					select {
					case err := <-done:
						if err != nil {
							t.Error(err)
						}
					case <-time.After(5 * time.Second):
						t.Fatal("shutdown stalled")
					}
				})
				t.Cleanup(stop)
				return stop
			}
			start(fmt.Sprintf(`vpn: {protocol: atrust, server: '%s', username: blocked, password: example, atrust: {auth_domain: lab}}
connection: {reconnect: false, tls: {verify: false}}
network: {mode: %s, unified_id: vpn, dns: {mode: auto}}
`, portal, mode))
			sshProfile := func(name string, port int, pin, hosts string) string {
				return fmt.Sprintf(`vpn: {protocol: ssh, server: lab, username: tester, password: pass}
connection:
  reconnect: false
  ssh: {config_file: '%s', port: "%d", fingerprint: '%s'}
network:
  mode: %s
  unified_id: %s
  routes: {mode: manual, include: ["10.3.0.7:443","10.3.0.8:22","10.3.0.9:443"], exclude: [10.3.0.9]}
  hosts:%s
`, conf, port, pin, mode, name, hosts)
			}
			var dialer socks5.ContextDialer
			if mode == "tun" {
				stack, err := vpn.New(&protocol.Tunnel{IP: link.ip, PacketConn: forwardPackets{link.transport}}, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer stack.Close()
				dialer = stack
			} else {
				d, err := socks5.New("socks5h://"+listen, 3*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				dialer = d
			}
			type attempts struct{ primary, secondary, vpn int32 }
			counts := func() attempts { return attempts{primary.Load(), secondary.Load(), gateway.Load()} }
			check := func(host string, want attempts) {
				t.Helper()
				dest := host
				if mode == "tun" {
					dest = sharedLookup(t, link, host).String()
				}
				before := counts()
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(dest, "443"))
				if conn != nil {
					defer conn.Close()
				}
				after := counts()
				delta := attempts{after.primary - before.primary, after.secondary - before.secondary, after.vpn - before.vpn}
				denied := want == (attempts{})
				if denied && mode == "unified_socks" && fmt.Sprint(err) != "SOCKS5 CONNECT rejected (code 2)" {
					t.Errorf("%s: expected a SOCKS policy denial, got %v", host, err)
				}
				if delta != want || (err != nil) != denied || ctx.Err() != nil {
					t.Errorf("%s: backend attempts %+v, want %+v, dial error %v", host, delta, want, err)
				}
			}
			// Confirm both competing VPN resources really are reachable.
			check("blocked.example", attempts{vpn: 1})
			check("same.example", attempts{vpn: 1})
			stopA := start(sshProfile("primary", portA, pinA, `
    blocked.example: 10.3.0.9  # excluded IP
    same.example: 10.3.0.8     # port 22 only
    allow.example: 10.3.0.7
    tie.example: 10.3.0.7
    pinned.example: 10.3.0.7
    forced.example: 10.3.0.9`))
			start(sshProfile("secondary", portB, pinB, `
    second.example: 10.3.0.7
    tie.example: 10.3.0.7
    pinned.example: 10.3.0.7
    forced.example: 10.3.0.7`))
			check("blocked.example", attempts{})
			check("same.example", attempts{})
			check("allow.example", attempts{primary: 1})
			check("second.example", attempts{secondary: 1})
			check("tie.example", attempts{})
			check("pinned.example", attempts{primary: 1})
			check("forced.example", attempts{})
			stopA()
			check("blocked.example", attempts{})
			check("same.example", attempts{})
			check("tie.example", attempts{})
			check("pinned.example", attempts{})
			check("second.example", attempts{secondary: 1})
		})
	}
}
