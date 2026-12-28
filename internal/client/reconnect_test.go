package client

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"uneasyconnect/internal/easyconnect"
	"uneasyconnect/internal/protocol"
)

func TestReconnectPolicy(t *testing.T) {
	for _, tc := range []struct {
		name  string
		err   error
		retry bool
	}{
		{"code8", &easyconnect.ChannelRejectedError{Code: 8}, true},
		{"unknown code", &easyconnect.ChannelRejectedError{Code: 42}, false},
		{"expired", easyconnect.ErrSessionExpired, true},
		{"server logout", easyconnect.ErrSessionTerminated, false},
		{"server logout during disconnect", errors.Join(easyconnect.ErrSessionTerminated, io.EOF), false},
		{"gateway unavailable", &easyconnect.HTTPStatusError{Status: 503}, true},
		{"HTTP auth denied", &easyconnect.HTTPStatusError{Status: 401}, false},
		{"transport", &net.OpError{Op: "read", Net: "tcp", Err: io.EOF}, true},
		{"deadline", context.DeadlineExceeded, true},
		{"cancel", context.Canceled, false},
		{"certificate", &net.OpError{Op: "dial", Err: x509.UnknownAuthorityError{}}, false},
		{"credentials", errors.New("VPN rejected username/password authentication"), false},
		{"MFA", errors.New("additional authentication required"), false},
		{"password change uncertain", &stopReconnectError{io.EOF}, false},
		{"cleanup", joinCleanup(io.EOF, errors.New("DNS revert failed")), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if retrySession(tc.err) != tc.retry {
				t.Fatal(tc.err)
			}
		})
	}
}

func TestReconnectBackoffAndStableReset(t *testing.T) {
	now := time.Unix(1, 0)
	calls := 0
	var delays []time.Duration
	err := superviseSessions(context.Background(), true, io.Discard, func(ctx context.Context, reconnecting bool, ready func()) error {
		calls++
		if reconnecting != (calls > 1) {
			t.Fatal("wrong authentication mode")
		}
		if calls == 9 {
			return nil
		}
		if calls == 8 {
			ready()
			now = now.Add(time.Minute)
		}
		return io.EOF
	}, func(ctx context.Context, d time.Duration) error { delays = append(delays, d); return nil }, func() time.Time { return now })
	want := []time.Duration{1, 2, 4, 8, 16, 30, 30, 1}
	for i := range want {
		want[i] *= time.Second
	}
	if err != nil || !reflect.DeepEqual(delays, want) {
		t.Fatalf("%v %v", delays, err)
	}
}

func TestReconnectCancellationAndDisabled(t *testing.T) {
	for _, enabled := range []bool{true, false} {
		ctx, cancel := context.WithCancel(context.Background())
		calls := 0
		err := superviseSessions(ctx, enabled, io.Discard, func(context.Context, bool, func()) error { calls++; return io.EOF }, func(ctx context.Context, d time.Duration) error { cancel(); return waitReconnect(ctx, time.Hour) }, time.Now)
		cancel()
		if calls != 1 || enabled && err != nil || !enabled && !errors.Is(err, io.EOF) {
			t.Fatalf("%d %v", calls, err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cleanup := errors.New("resolver removal failed")
	err := runReconnect(ctx, true, io.Discard, func(context.Context, bool, func()) error { cancel(); return joinCleanup(io.EOF, cleanup) })
	if !errors.Is(err, cleanup) {
		t.Fatal("cancellation swallowed cleanup failure", err)
	}
}

type reconnectPackets struct {
	failed chan struct{}
	closed chan struct{}
	once   sync.Once
	closes atomic.Int32
}

func (p *reconnectPackets) Read([]byte) (int, error) {
	select {
	case <-p.failed:
		return 0, &easyconnect.ChannelRejectedError{Code: 8}
	case <-p.closed:
		return 0, net.ErrClosed
	}
}
func (p *reconnectPackets) Write(b []byte) (int, error) { return len(b), nil }
func (p *reconnectPackets) Close() error {
	p.once.Do(func() { p.closes.Add(1); close(p.closed) })
	return nil
}

type reconnectClient struct {
	packets   *reconnectPackets
	ip        netip.Addr
	resources easyconnect.Resources
	logins    int
	closed    bool
}

func (c *reconnectClient) Login(context.Context, string, string) error { c.logins++; return nil }
func (c *reconnectClient) Close()                                      { c.closed = true }
func (c *reconnectClient) OpenTunnel(context.Context) (*protocol.Tunnel, error) {
	return &protocol.Tunnel{IP: c.ip, PacketConn: c.packets}, nil
}
func (c *reconnectClient) Resources() (easyconnect.Resources, error) { return c.resources, nil }
func (c *reconnectClient) KeepAlive(context.Context) error           { return easyconnect.ErrSessionExpired }

func TestSOCKSSessionRecreatedAfterCode8(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := ln.Addr().String()
	ln.Close()
	cfg := &Config{connectionState: connectionState{Listen: address, Username: "test", Password: "secret"}, Protocol: "easyconnect", Mode: "socks", Timeout: "1s", DNS: "auto"}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var clients []*reconnectClient
	var contexts []context.Context
	var out bytes.Buffer
	err = superviseSessions(ctx, true, &out, func(ctx context.Context, reconnecting bool, ready func()) error {
		c := &reconnectClient{packets: &reconnectPackets{failed: make(chan struct{}), closed: make(chan struct{})}, ip: netip.AddrFrom4([4]byte{10, 0, 0, byte(len(clients) + 2)})}
		clients = append(clients, c)
		contexts = append(contexts, ctx)
		defer c.Close()
		return (outboundPath{}).runClientSession(ctx, cfg, c, &out, reconnecting, func() {
			ready()
			if len(clients) == 1 {
				close(c.packets.failed)
			} else {
				cancel()
			}
		})
	}, func(context.Context, time.Duration) error {
		if len(clients) != 1 || !clients[0].closed || clients[0].packets.closes.Load() != 1 || contexts[0].Err() == nil {
			t.Fatal("old session not completely released")
		}
		ln, err := net.Listen("tcp", address)
		if err != nil {
			t.Fatal("SOCKS port leaked", err)
		}
		ln.Close()
		return nil
	}, time.Now)
	if err != nil || len(clients) != 2 {
		t.Fatalf("sessions=%d err=%v", len(clients), err)
	}
	for _, c := range clients {
		if c.logins != 1 || !c.closed || c.packets.closes.Load() != 1 {
			t.Fatal("incomplete client lifecycle")
		}
	}
	if strings.Contains(out.String(), "secret") {
		t.Fatal("credential logged")
	}
	ln, err = net.Listen("tcp", address)
	if err != nil {
		t.Fatal("final SOCKS listener leaked", err)
	}
	ln.Close()
}

func TestReconnectConfiguration(t *testing.T) {
	for _, tc := range []struct {
		protocol, value string
		want, fail      bool
	}{
		{"easyconnect", "", true, false}, {"easyconnect", "false", false, false}, {"easyconnect", "true", true, false},
		{"atrust", "", true, false}, {"atrust", "true", true, false}, {"atrust", "false", false, false},
		{"topsec", "", true, false}, {"topsec", "true", true, false}, {"topsec", "false", false, false}, {"easyconnect", "\"true\"", false, true},
	} {
		input := strings.Replace(minimalConfig, "protocol: easyconnect", "protocol: "+tc.protocol, 1)
		if tc.value != "" {
			input += "connection:\n  reconnect: " + tc.value + "\n"
		}
		c, err := loadConfig(writeConfig(t, input))
		if (err != nil) != tc.fail || err == nil && c.Reconnect != tc.want {
			t.Fatalf("%+v: %v %+v", tc, err, c.Reconnect)
		}
	}
}
