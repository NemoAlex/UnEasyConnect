package socks5

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func TestServerRelayAndShutdown(t *testing.T) {
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		for {
			c, err := target.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, listener, &net.Dialer{Timeout: time.Second}) }()
	d, _ := New("socks5h://"+listener.Addr().String(), time.Second)
	conn, err := d.DialContext(ctx, "tcp", target.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(time.Second))
	if _, err := conn.Write([]byte("hello through SOCKS5")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 20)
	if _, err := io.ReadFull(conn, b); err != nil || string(b) != "hello through SOCKS5" {
		t.Fatalf("relay: %q %v", b, err)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server did not close active sessions")
	}
}

type blockingDialer struct {
	delay time.Duration
}

func (d blockingDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	time.Sleep(d.delay)
	return nil, errors.New("upstream unavailable")
}

func TestSlowDialStillReplies(t *testing.T) {
	old := socksHandshakeTimeout
	socksHandshakeTimeout = 30 * time.Millisecond
	t.Cleanup(func() { socksHandshakeTimeout = old })
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go Serve(ctx, listener, blockingDialer{delay: 80 * time.Millisecond})
	c, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Second))
	if _, err := c.Write([]byte{5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, 0, 80}); err != nil {
		t.Fatal(err)
	}
	greet := make([]byte, 2)
	if _, err := io.ReadFull(c, greet); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 10)
	if _, err := io.ReadFull(c, reply); err != nil {
		t.Fatal(err)
	}
	if reply[1] != 5 {
		t.Fatalf("reply code %d", reply[1])
	}
}

func TestListenerFailureClosesIdleClients(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- Serve(context.Background(), listener, &net.Dialer{}) }()
	c, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// Complete negotiation so the server has definitely accepted this client,
	// then leave the request unfinished while its listener is closed externally.
	c.SetDeadline(time.Now().Add(time.Second))
	c.Write([]byte{5, 1, 0})
	b := make([]byte, 2)
	if _, err := io.ReadFull(c, b); err != nil {
		t.Fatal(err)
	}
	listener.Close()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("listener failure should be reported")
		}
	case <-time.After(time.Second):
		t.Fatal("idle client prevented shutdown")
	}
}
