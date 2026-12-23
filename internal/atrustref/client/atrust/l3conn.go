package atrust

import (
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"uneasyconnect/internal/atrustref/client"
	"uneasyconnect/internal/atrustref/log"
)

type L3Conn struct {
	l3Tunnel    *L3Tunnel
	writePacket func([]byte) error
	recvLock    sync.Mutex
	closeCh     chan struct{}
	closeOnce   sync.Once
}

// try best to read, if return err!=nil, please panic
func (c *L3Conn) Read(p []byte) (n int, err error) {
	c.recvLock.Lock()
	defer c.recvLock.Unlock()
	select {
	case data := <-c.l3Tunnel.dataChan:
		if len(p) < len(data) {
			return 0, io.ErrShortBuffer
		}
		n = copy(p, data)
		return n, nil
	case <-c.closeCh:
		return 0, net.ErrClosed
	case <-c.l3Tunnel.closeCh:
		return 0, io.EOF
	}
}

// try best to write, if return err!=nil, please panic
func (c *L3Conn) Write(p []byte) (n int, err error) {
	select {
	case <-c.closeCh:
		return 0, net.ErrClosed
	case <-c.l3Tunnel.closeCh:
		return 0, net.ErrClosed
	default:
	}
	n = len(p)
	if c.writePacket != nil {
		err = c.writePacket(p)
	} else {
		err = c.l3Tunnel.processIPV4(p)
	}
	// A packet for a destination outside the granted resources must only fail
	// that connection. Dropping it keeps the tunnel and the VPN session alive.
	if errors.Is(err, client.ErrResourceNotFound) {
		logResourceDrop(err)
		return n, nil
	}
	return n, err
}

var lastResourceDrop atomic.Int64

func logResourceDrop(err error) {
	now := time.Now().Unix()
	last := lastResourceDrop.Load()
	if now-last >= 2 && lastResourceDrop.CompareAndSwap(last, now) {
		log.Printf("Drop packet for unauthorized resource: %v", err)
	}
}

func (c *L3Conn) Close() error {
	c.closeOnce.Do(func() { close(c.closeCh) })
	return nil
}

func (t *L3Tunnel) NewL3Conn() (io.ReadWriteCloser, error) {
	conn := &L3Conn{
		l3Tunnel: t,
		closeCh:  make(chan struct{}),
	}

	return conn, nil
}
