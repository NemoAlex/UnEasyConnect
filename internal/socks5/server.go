package socks5

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

var ErrDenied = errors.New("SOCKS5 destination denied by policy")

type tcpOnly struct{ ContextDialer }

func ServeTCP(ctx context.Context, ln net.Listener, d ContextDialer) error {
	return Serve(ctx, ln, tcpOnly{d})
}

type ContextDialer interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}

// Serve exposes CONNECT and UDP ASSOCIATE on a loopback listener. The supplied dialer is
// the VPN stack; no system-network fallback exists here.
func Serve(ctx context.Context, ln net.Listener, d ContextDialer) error {
	host, _, err := net.SplitHostPort(ln.Addr().String())
	if err != nil || !net.ParseIP(host).IsLoopback() {
		return errors.New("local SOCKS5 listener must bind a loopback IP")
	}
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer func() { cancel(); ln.Close(); wg.Wait() }()
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer conn.Close()
			stop := context.AfterFunc(ctx, func() { conn.Close() })
			defer stop()
			serveConn(ctx, conn, d, 15*time.Second)
		}()
	}
}

func serveConn(ctx context.Context, c net.Conn, d ContextDialer, socksHandshakeTimeout time.Duration) {
	c.SetDeadline(time.Now().Add(socksHandshakeTimeout))
	hello := make([]byte, 2)
	if _, err := io.ReadFull(c, hello); err != nil || hello[0] != 5 || hello[1] == 0 {
		return
	}
	methods := make([]byte, int(hello[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	supported := false
	for _, m := range methods {
		if m == 0 {
			supported = true
		}
	}
	if !supported {
		write(c, []byte{5, 255})
		return
	}
	if write(c, []byte{5, 0}) != nil {
		return
	}
	header := make([]byte, 4)
	if _, err := io.ReadFull(c, header); err != nil || header[0] != 5 || header[2] != 0 {
		return
	}
	reply := func(code byte) { write(c, []byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0}) }
	if _, tcp := d.(tcpOnly); header[1] != 1 && (tcp || header[1] != 3) {
		reply(7)
		return
	}
	var host string
	switch header[3] {
	case 1:
		b := make([]byte, 4)
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case 3:
		b := make([]byte, 1)
		if _, err := io.ReadFull(c, b); err != nil || b[0] == 0 {
			return
		}
		name := make([]byte, int(b[0]))
		if _, err := io.ReadFull(c, name); err != nil {
			return
		}
		host = string(name)
	default:
		reply(8)
		return
	}
	port := make([]byte, 2)
	if _, err := io.ReadFull(c, port); err != nil {
		return
	}
	p := binary.BigEndian.Uint16(port)
	if header[1] == 3 {
		serveUDP(ctx, c, d, host, p)
		return
	}
	if p == 0 {
		reply(1)
		return
	}
	// The handshake deadline must not still be running when the dial returns.
	// A tunnel that takes longer than that deadline otherwise closes the client
	// before the success or failure reply can be written.
	c.SetDeadline(time.Time{})
	dialCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	upstream, err := d.DialContext(dialCtx, "tcp", net.JoinHostPort(host, strconv.Itoa(int(p))))
	cancel()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if err != nil {
		if errors.Is(err, ErrDenied) {
			reply(2)
		} else {
			reply(5)
		}
		return
	}
	defer upstream.Close()
	stop := context.AfterFunc(ctx, func() { upstream.Close() })
	defer stop()
	reply(0)
	c.SetDeadline(time.Time{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		io.Copy(upstream, c)
		if cw, ok := upstream.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		} else {
			upstream.Close()
		}
	}()
	io.Copy(c, upstream)
	c.Close()
	upstream.Close()
	<-done
}
