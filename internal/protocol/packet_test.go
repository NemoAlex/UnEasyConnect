package protocol

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func TestCallerOwnedPacketStorage(t *testing.T) {
	for _, size := range []int{20, 1400, MaxPacketSize} {
		payload := bytes.Repeat([]byte{1}, size)
		tun := &Tunnel{PacketConn: packetReaderStub{payload}}
		if _, err := tun.ReadPacketInto(make([]byte, MaxPacketSize-1)); !errors.Is(err, io.ErrShortBuffer) {
			t.Fatal(err)
		}
		b := make([]byte, MaxPacketSize+16)
		got, err := ReadPacketInto(tun, b[16:])
		if err != nil || !bytes.Equal(got, payload) || &got[0] != &b[16] {
			t.Fatal(size, err)
		}
		saved, err := tun.ReadPacket()
		clear(got)
		if err != nil || !bytes.Equal(saved, payload) {
			t.Fatal("independent packet retained reused storage")
		}
	}
}
func TestSharedOptions(t *testing.T) {
	valid := Options{Server: "https://vpn.example", Dialer: &net.Dialer{}, Timeout: time.Second}
	u, port, err := valid.Validate()
	if err != nil || u.Hostname() != "vpn.example" || port != "443" {
		t.Fatal(u, port, err)
	}
	for _, server := range []string{"http://vpn.example", "https://vpn.example:0", "https://user@vpn.example", "https://vpn.example/path", "https://vpn.example:99999"} {
		bad := valid
		bad.Server = server
		if _, _, err = bad.Validate(); err == nil {
			t.Fatal(server)
		}
	}
}
