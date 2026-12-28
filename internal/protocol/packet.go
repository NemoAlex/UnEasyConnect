// Package protocol defines the contracts shared by VPN transports and access modes.
package protocol

import "io"

const MaxPacketSize = 65535

type PacketTunnel interface {
	ReadPacket() ([]byte, error)
	WritePacket([]byte) error
	Close() error
}

// PacketReader reads a single packet into caller-owned storage. The returned
// slice aliases buf and must be consumed before that buffer is reused.
type PacketReader interface {
	ReadPacketInto(buf []byte) ([]byte, error)
}

func ReadPacketInto(src PacketTunnel, buf []byte) ([]byte, error) {
	if len(buf) < MaxPacketSize {
		return nil, io.ErrShortBuffer
	}
	if fast, ok := src.(PacketReader); ok {
		return fast.ReadPacketInto(buf)
	}
	p, err := src.ReadPacket()
	if err != nil {
		return nil, err
	}
	if len(p) > len(buf) {
		return nil, io.ErrShortBuffer
	}
	return buf[:copy(buf, p)], nil
}
