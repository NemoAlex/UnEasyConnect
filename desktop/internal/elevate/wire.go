// Package elevate runs only the system TUN operations in a temporary privileged
// process. VPN authentication, SSH, configuration files and the UI stay in the
// desktop process. Each interface has independent control and packet streams.
package elevate

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/xtaci/smux"

	"uneasyconnect/internal/systemtun"
)

func muxConfig() *smux.Config {
	cfg := smux.DefaultConfig()
	cfg.Version = 2 // Per-stream flow control keeps slow VPNs independent.
	cfg.MaxStreamBuffer = 512 * 1024
	return cfg
}

// There are no caller-supplied device names, executable paths or commands.
// Mappings is separate because Plan omits it from CLI diagnostic JSON.
type request struct {
	Op       string
	IP       netip.Addr
	Plan     *systemtun.Plan
	Mappings []string
	Resolver netip.AddrPort
}
type response struct {
	Name, Error    string
	Setup          *systemtun.SetupError  `json:",omitempty"`
	Events         []systemtun.RouteEvent `json:",omitempty"`
	RollbackFailed bool                   `json:",omitempty"`
	NotOwned       bool                   `json:",omitempty"`
}

const maxControl = 2 << 20

func send(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(b) > maxControl {
		return errors.New("TUN 控制消息过长")
	}
	var size [4]byte
	binary.BigEndian.PutUint32(size[:], uint32(len(b)))
	if _, err = w.Write(size[:]); err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}
func receive(r io.Reader, v any) error {
	var size [4]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(size[:])
	if n == 0 || n > maxControl {
		return errors.New("invalid TUN control frame")
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// Exactly one reader and one writer per stream. Binary framing avoids
// serializing IP packets as JSON or making a round trip per packet.
type packets struct {
	net.Conn
	buf     []byte
	dynamic sync.Map
	once    sync.Once
}

func (p *packets) Close() error {
	var err error
	p.once.Do(func() { err = p.Conn.Close() })
	return err
}

func (p *packets) WritePacket(b []byte) error {
	if len(b) < 20 || len(b) > 65535 {
		return errors.New("invalid TUN packet length")
	}
	if cap(p.buf) < len(b)+2 {
		p.buf = make([]byte, len(b)+2)
	}
	frame := p.buf[:2+len(b)]
	binary.BigEndian.PutUint16(frame, uint16(len(b)))
	copy(frame[2:], b)
	_, err := p.Write(frame)
	return err
}
func (p *packets) ReadPacket() ([]byte, error) {
	return p.ReadPacketInto(make([]byte, 65535))
}
func (p *packets) ReadPacketInto(buf []byte) ([]byte, error) {
	if len(buf) < 65535 {
		return nil, io.ErrShortBuffer
	}
	size := buf[:2]
	if _, err := io.ReadFull(p, size[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint16(size[:])
	if n < 20 {
		return nil, errors.New("short TUN packet")
	}
	b := buf[:n]
	if _, err := io.ReadFull(p, b); err != nil {
		return nil, err
	}
	if b[0]>>4 != 4 || b[0]&15 < 5 || int(b[0]&15)*4 > len(b) || binary.BigEndian.Uint16(b[2:4]) != n {
		return nil, errors.New("invalid IPv4 TUN packet")
	}
	return b, nil
}
func (p *packets) AllowsPacket(b []byte) bool {
	if len(b) < 20 {
		return false
	}
	_, ok := p.dynamic.Load(netip.AddrFrom4([4]byte(b[16:20])))
	return ok
}

// The caller must serialize a request and its reply.
func call(c net.Conn, r request) (response, error) {
	var reply response
	c.SetDeadline(time.Now().Add(2 * time.Minute))
	if err := send(c, r); err != nil {
		return reply, err
	}
	if err := receive(c, &reply); err != nil {
		return reply, err
	}
	if reply.Error != "" {
		if reply.NotOwned {
			return reply, systemtun.ErrRouteNotOwned
		}
		err := errors.New(reply.Error)
		if reply.Setup != nil {
			reply.Setup.Err = err
			err = reply.Setup
		}
		if reply.RollbackFailed {
			err = &systemtun.RouteRollbackError{Err: err}
		}
		return reply, err
	}
	return reply, nil
}
