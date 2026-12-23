package atrust

import (
	"encoding/binary"
	"net"
	"testing"

	"uneasyconnect/internal/atrustref/internal/ipresource"
	"uneasyconnect/internal/atrustref/internal/zctcpip"
)

func TestProcessIPV4DropsUnmatchedTCP(t *testing.T) {
	tunnel := &L3Tunnel{resourceIndex: ipresource.New(nil)}
	packet := make(zctcpip.IPv4Packet, 40)
	packet[0] = 0x45
	binary.BigEndian.PutUint16(packet[2:], 40)
	packet[9] = byte(zctcpip.TCP)
	copy(packet[16:20], net.IPv4(172, 16, 0, 35).To4())
	binary.BigEndian.PutUint16(packet[22:24], 80)
	if err := tunnel.processIPV4(packet); err != nil {
		t.Fatal(err)
	}
}
