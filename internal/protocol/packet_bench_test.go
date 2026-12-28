package protocol

import (
	"fmt"
	"testing"
)

type packetReaderStub struct{ payload []byte }

func (r packetReaderStub) Read(b []byte) (int, error)  { return copy(b, r.payload), nil }
func (r packetReaderStub) Write(b []byte) (int, error) { return len(b), nil }
func (r packetReaderStub) Close() error                { return nil }

func BenchmarkReadPacketInto(b *testing.B) {
	for _, n := range []int{64, 1400} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			t := &Tunnel{PacketConn: packetReaderStub{payload: make([]byte, n)}}
			buf := make([]byte, MaxPacketSize)
			b.ReportAllocs()
			for b.Loop() {
				p, err := t.ReadPacketInto(buf)
				if err != nil || len(p) != n {
					b.Fatal(err)
				}
			}
		})
	}
}
