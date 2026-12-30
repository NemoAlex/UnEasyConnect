package sshtransport

import (
	"net"
	"sync/atomic"
	"time"
)

// Each hop has its own inbound stream. An active jump host must not mask
// a stalled destination inside its direct-tcpip channel.
type activityConn struct {
	net.Conn
	start time.Time
	last  atomic.Int64
}

func (a *activityConn) Read(b []byte) (int, error) {
	n, err := a.Conn.Read(b)
	if n > 0 {
		a.last.Store(int64(time.Since(a.start)))
	}
	return n, err
}

type requester interface {
	SendRequest(string, bool, []byte) (bool, []byte, error)
}

func (c *Client) keepalive(a *activityConn, server requester, interval time.Duration, countMax int) {
	timer := time.NewTimer(interval)
	defer timer.Stop()
	replies := make(chan error, 1)
	pending := false
	var seen int64
	missed := 0
	for {
		select {
		case <-c.done:
			return
		case err := <-replies:
			if err != nil {
				c.Close()
				return
			}
			pending = false
		case <-timer.C:
			last := a.last.Load()
			if last != seen {
				seen, missed = last, 0
			}
			if idle := time.Since(a.start) - time.Duration(last); idle < interval {
				timer.Reset(interval - idle)
				continue
			}
			if missed >= countMax {
				c.Close()
				return
			}
			missed++
			// x/crypto/ssh serializes requests that need a reply. Count
			// silent intervals without queuing more blocked goroutines.
			if !pending {
				pending = true
				go func() {
					_, _, err := server.SendRequest("keepalive@openssh.com", true, nil)
					replies <- err
				}()
			}
			timer.Reset(interval)
		}
	}
}
