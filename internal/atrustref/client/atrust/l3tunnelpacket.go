package atrust

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"strings"

	"uneasyconnect/internal/atrustref/client"
	"uneasyconnect/internal/atrustref/internal/ipresource"
	"uneasyconnect/internal/atrustref/internal/zctcpip"
)

func (c *L3Conn) processIPV4(packet zctcpip.IPv4Packet) error {
	t := c.l3Tunnel
	if c.proxy != nil {
		dst := netip.AddrFrom4([4]byte(packet[16:20]))
		if alias, reserved := c.proxy.target(dst); reserved {
			if alias.name == "" || packet.Protocol() != zctcpip.TCP && packet.Protocol() != zctcpip.UDP {
				return nil
			}
			return c.routeAlias(packet, alias, dst, nil)
		}
	}
	protocol := ""
	port := -1
	switch packet.Protocol() {
	case zctcpip.TCP:
		protocol = "tcp"
		port = int(zctcpip.TCPPacket(packet.Payload()).DestinationPort())
	case zctcpip.UDP:
		protocol = "udp"
		port = int(zctcpip.UDPPacket(packet.Payload()).DestinationPort())
	case zctcpip.ICMP:
		protocol = "icmp"
	default:
		// An unsupported protocol is not a dead tunnel. Drop it.
		return nil
	}

	resource, ok := matchL3IPResource(t.resourceIndex, packet.DestinationIP(), protocol, port)
	if ok {
		if t.client != nil && t.client.Excluded(resource.AppID, "", netip.AddrFrom4([4]byte(packet[16:20])), protocol, port) {
			return nil
		}
		return c.writePacket(packet, resource.AppID, resource.NodeGroupID)
	}

	// A policy miss affects only this packet. Preserve actual write errors above.
	if t.reportMiss != nil {
		t.reportMiss()
	}
	return nil
}

func matchL3IPResource(index *ipresource.Index, destination net.IP, protocol string, port int) (client.IPResource, bool) {
	return index.MatchWhere(destination, protocol, port, func(resource client.IPResource) bool {
		return protocol != "tcp" || resource.EnableTCPPrefL3
	})
}

func (c *L3Conn) writePacket(packet zctcpip.IPv4Packet, appID, nodeGroupID string) error {
	return c.writeDomainPacket(packet, appID, nodeGroupID, "", netip.Addr{})
}

func (c *L3Conn) writeDomainPacket(packet zctcpip.IPv4Packet, appID, nodeGroupID, domain string, alias netip.Addr) error {
	t := c.l3Tunnel
	meta, err := buildPacketMeta(packet)
	if err != nil {
		return err
	}
	meta.key = connTrackKey(meta)
	meta.domain, meta.alias = domain, alias

	// Only drop packets while recovery continues in the background. A
	// closed handle or an explicit rejection still terminates the wait.
	conn, err := c.getConn(nodeGroupID)
	if errors.Is(err, errL3Connecting) {
		return nil
	}
	if err != nil {
		return err
	}
	err = conn.WritePacket(meta, appID, packet)
	for retry := 0; retry < 1 && isClosedConnErr(err); retry++ {
		// If the cached tunnel conn was closed by network flaps, evict it and retry.
		log.Printf("Write packet failed with closed connection, evicting conn and retrying: %v", err)
		t.evictConn(nodeGroupID, conn)
		retryConn, retryErr := c.getConn(nodeGroupID)
		if errors.Is(retryErr, errL3Connecting) {
			return nil
		}
		if retryErr != nil {
			return retryErr
		}
		conn = retryConn
		err = conn.WritePacket(meta, appID, packet)
	}
	if isAuthTimeoutErr(err) {
		log.Printf("Drop packet after conntrack authentication timed out: %v", err)
		return nil
	}
	if isClosedConnErr(err) {
		log.Printf("Drop packet while l3-tunnel reconnect remains unavailable: %v", err)
		t.evictConn(nodeGroupID, conn)
		return nil
	}
	return err
}

func isClosedConnErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, net.ErrClosed) {
		return true
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	return strings.Contains(err.Error(), "use of closed network connection")
}

func isAuthTimeoutErr(err error) bool {
	return errors.Is(err, errL3TunnelAuthTimeout)
}

func buildPacketMeta(packet zctcpip.IPv4Packet) (packetMeta, error) {
	if packet.Protocol() == zctcpip.ICMP {
		meta := packetMeta{
			atype:   4,
			proto:   int(packet.Protocol()),
			srcIP:   packet.SourceIP(),
			dstIP:   packet.DestinationIP(),
			srcPort: 0,
			dstPort: 0,
		}
		if data := packet.Payload(); len(data) >= 8 && (data[0] == zctcpip.ICMPTypePingRequest || data[0] == zctcpip.ICMPTypePingResponse) {
			meta.echo = true
			meta.echoID = binary.BigEndian.Uint16(data[4:])
		}
		return meta, nil
	}

	var srcPort, dstPort uint16
	switch packet.Protocol() {
	case zctcpip.TCP:
		tcpPacket := zctcpip.TCPPacket(packet.Payload())
		srcPort = tcpPacket.SourcePort()
		dstPort = tcpPacket.DestinationPort()
	case zctcpip.UDP:
		udpPacket := zctcpip.UDPPacket(packet.Payload())
		srcPort = udpPacket.SourcePort()
		dstPort = udpPacket.DestinationPort()
	default:
		return packetMeta{}, fmt.Errorf("unsupported protocol %d", packet.Protocol())
	}

	return packetMeta{
		atype:   4,
		proto:   int(packet.Protocol()),
		srcIP:   packet.SourceIP(),
		dstIP:   packet.DestinationIP(),
		srcPort: srcPort,
		dstPort: dstPort,
	}, nil
}

func validTransportPacket(p zctcpip.IPv4Packet) bool {
	if !p.Valid() || p[0]>>4 != 4 || p.HeaderLen() < 20 || int(p.TotalLen()) != len(p) || binary.BigEndian.Uint16(p[6:])&0x3fff != 0 {
		return false
	}
	data := p.Payload()
	switch p.Protocol() {
	case zctcpip.TCP:
		if len(data) < 20 {
			return false
		}
		size := int(data[12]>>4) * 4
		return size >= 20 && size <= len(data)
	case zctcpip.UDP:
		return len(data) >= zctcpip.UDPHeaderSize && int(zctcpip.UDPPacket(data).Length()) == len(data)
	case zctcpip.ICMP:
		return len(data) >= 8
	}
	return false
}

func rewriteFlow(p zctcpip.IPv4Packet, ip netip.Addr, incoming bool, id uint16) {
	data := p.Payload()
	switch {
	case p.Protocol() == zctcpip.ICMP:
		binary.BigEndian.PutUint16(data[4:], id)
		zctcpip.ICMPPacket(data).ResetChecksum()
	case incoming:
		binary.BigEndian.PutUint16(data[2:], id)
	default:
		binary.BigEndian.PutUint16(data, id)
	}
	rewriteIP(p, ip, incoming)
}

// L3 packets must carry the actual destination on the wire. Restore the
// virtual source from this flow's conntrack on the way back to the OS.
func rewriteIP(p zctcpip.IPv4Packet, ip netip.Addr, incoming bool) {
	if ip.Is4() {
		if incoming {
			p.SetSourceIP(ip.AsSlice())
		} else {
			p.SetDestinationIP(ip.AsSlice())
		}
		p.ResetChecksum()
	}
	switch p.Protocol() {
	case zctcpip.TCP:
		zctcpip.TCPPacket(p.Payload()).ResetChecksum(p.PseudoSum())
	case zctcpip.UDP:
		u := zctcpip.UDPPacket(p.Payload())
		if u.Checksum() != 0 {
			u.ResetChecksum(p.PseudoSum())
			if u.Checksum() == 0 {
				u.SetChecksum([2]byte{255, 255})
			}
		}
	}
}
