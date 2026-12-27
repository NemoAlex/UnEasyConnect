package atrust

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	ref "uneasyconnect/internal/atrustref/client/atrust"
	"uneasyconnect/internal/easyconnect"
)

func TestSPANodeScope(t *testing.T) {
	plain, protected := new(spaRouteRecorder), new(spaRouteRecorder)
	d := transport{Dialer: plain, spa: protected, spaGateway: "vpn.example:443", config: &tls.Config{InsecureSkipVerify: true}}
	nodes := map[string]ref.NodeGroup{"g": {WAN: []string{"node.example:8443"}, LAN: []string{"192.0.2.2:441"}}}
	if err := d.ConfigureSPANodes(nodes); err == nil || len(d.spaNodes) > 0 {
		t.Fatal("trusted nodes from unverified gateway")
	}
	d.config = (easyconnect.Options{Fingerprints: easyconnect.Fingerprints{[32]byte{}: {}}}).GatewayTLSConfig()
	if err := d.ConfigureSPANodes(nodes); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	d.DialContext(ctx, "tcp", "node.example:8443") // Not a tunnel connection.
	d.DialNodeContext(ctx, "tcp", "web.example:443", "192.0.2.1:443")
	d.DialNodeContext(ctx, "tcp", "node.example:8443", "192.0.2.1:8443")
	d.DialNodeContext(ctx, "tcp", "node.example:8443", "[2001:db8::4]:8443")
	d.DialNodeContext(ctx, "tcp", "192.0.2.2:441", "192.0.2.2:441")
	for _, target := range []string{"192.0.2.1:441", "127.0.0.1:8443", "169.254.169.254:8443", "other.example:8443", "[ff02::1]:8443"} {
		d.DialNodeContext(ctx, "tcp", "node.example:8443", target)
	}
	d.DialNodeContext(ctx, "tcp", "192.0.2.2:441", "192.0.2.3:441")
	if plain.count != 1 || !slices.Equal(protected.targets, []string{"192.0.2.1:8443", "[2001:db8::4]:8443", "192.0.2.2:441"}) {
		t.Fatalf("plain=%d protected=%d", plain.count, protected.count)
	}
}

type spaTestNode struct {
	failFirstVIP                         *atomic.Bool
	address                              string
	udp                                  net.PacketConn
	hellos, missing, pings, vip, streams atomic.Int32
}

func newSPATestNode(t *testing.T, cert tls.Certificate, failFirstVIP *atomic.Bool) *spaTestNode {
	t.Helper()
	n := &spaTestNode{failFirstVIP: failFirstVIP}
	ln, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			n.hellos.Add(1)
			if !slices.Contains(h.Extensions, 0xff03) {
				n.missing.Add(1)
			}
			return nil, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	n.address = ln.Addr().String()
	n.udp, err = net.ListenPacket("udp4", n.address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { n.udp.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go n.serve(conn)
		}
	}()
	return n
}

func (n *spaTestNode) serve(conn net.Conn) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	var hello [3]byte
	if _, err := io.ReadFull(conn, hello[:]); err != nil {
		return
	} // TLS probe
	switch hello[2] {
	case 0x85:
		n.pings.Add(1)
		io.WriteString(conn, "\x05\x85This is the packet return data used by TCP test \n")
		return
	case 0xd0:
		n.vip.Add(1)
		if n.failFirstVIP != nil && n.failFirstVIP.CompareAndSwap(true, false) {
			return
		}
	case 0x81:
		n.streams.Add(1)
	default:
		return
	}
	var header [4]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return
	}
	// The fixture only uses IPv4 destinations.
	if _, err := io.CopyN(io.Discard, conn, int64(binary.BigEndian.Uint16(header[2:]))+10); err != nil {
		return
	}
	conn.Write([]byte{5, hello[2], 0x53, 0, 0, 2, '{', '}', 5, 0, 0, 1, 192, 0, 2, 8, 0, 0})
	if hello[2] == 0x81 {
		io.Copy(conn, conn)
	}
}

func TestSPATwoTunnelGroups(t *testing.T) {
	var a, backup, b, replacement *spaTestNode
	var refresh atomic.Bool
	portal := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/public/manifest":
			fmt.Fprint(w, `{"code":0,"data":{"server":"aTrust"}}`)
		case "/passport/v1/public/authConfig":
			fmt.Fprint(w, `{"code":0,"data":{"isLogin":1,"csrfToken":"fresh"}}`)
		case "/passport/v1/public/spaConfig":
			fmt.Fprint(w, `{"code":0,"data":{"udpSpa":{"enable":0}}}`)
		case "/controller/v1/user/clientResource":
			if refresh.Load() {
				body, err := io.ReadAll(r.Body)
				if err != nil || r.Header.Get("x-csrf-token") != "fresh" || string(body) != `{"resourceType":{"appList":{}}}` {
					t.Error("unexpected resource refresh")
				}
				fmt.Fprintf(w, `{"code":0,"data":{"appList":{"code":0,"data":{"config":{"nodeGroupConf":{"nodeGroupList":[
					{"id":"a","addressInfo":[{"type":"wan","address":%q},{"type":"lan","address":%q}]},
					{"id":"b","addressInfo":[{"type":"lan","address":%q}]}
				]}}}}}}`, a.address, backup.address, replacement.address)
				return
			}
			fmt.Fprintf(w, `{"code":0,"data":{"appList":{"code":0,"data":{
				"appInfo":[{"apps":[{"id":"app","nodeGroupId":"b","accessModel":"L3VPN","addressList":[{"host":"198.51.100.5","port":"443","protocol":"tcp"}]}]}],
				"config":{"nodeGroupConf":{"majorNodeGroup":{"id":"a"},"nodeGroupList":[
					{"id":"a","addressInfo":[{"type":"wan","address":%q},{"type":"lan","address":%q}]},
					{"id":"b","addressInfo":[{"type":"lan","address":%q},{"type":"other","address":"unused.invalid:441"}]}
				]}}}}}}`, a.address, backup.address, b.address)
		case "/passport/v1/user/logout":
			fmt.Fprint(w, `{"code":0}`)
		default:
			t.Error("unexpected portal request", r.URL.Path)
		}
	}))
	defer portal.Close()
	// Whichever line wins the probe fails its first VIP request.
	var failFirstVIP atomic.Bool
	failFirstVIP.Store(true)
	a = newSPATestNode(t, portal.TLS.Certificates[0], &failFirstVIP)
	backup = newSPATestNode(t, portal.TLS.Certificates[0], &failFirstVIP)
	b = newSPATestNode(t, portal.TLS.Certificates[0], nil)
	replacement = newSPATestNode(t, portal.TLS.Certificates[0], nil)
	udp, err := net.ListenPacket("udp4", portal.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	roots := x509.NewCertPool()
	roots.AddCert(portal.Certificate())
	c, err := New(easyconnect.Options{Server: portal.URL, Dialer: &net.Dialer{}, RootCAs: roots, Timeout: time.Second}, "", "00112233445566778899aabbccddeeff")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.EnableSPA(portal.Listener.Addr().String(), "AbC1-xyZ2-XpQr"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	c.session = c.newSession(ctx)
	c.session.Restore(c.device, "test", nil)
	c.login.SID = "test"
	tunnel, err := c.OpenTunnel(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.PacketConn.Close()
	if err := c.StartOnline(ctx); err != nil {
		t.Fatal(err)
	}
	if items := tunnel.ResourceInfo; len(items) != 1 || items[0].Address != "198.51.100.5" || items[0].Port != "443" || items[0].Protocol != "TCP" {
		t.Fatal("missing aTrust tunnel catalog", items)
	}
	if tunnel.IP.String() != "192.0.2.8" || a.vip.Load() != 1 || backup.vip.Load() != 1 || b.vip.Load() != 0 || len(c.d.spaNodes) != 3 {
		t.Fatal("wrong VIP or node set")
	}
	stream, err := c.core.DialTCP(ctx, &net.TCPAddr{IP: net.ParseIP("198.51.100.5"), Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	stream.SetDeadline(time.Now().Add(time.Second))
	if _, err = stream.Write([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	var reply [2]byte
	if _, err = io.ReadFull(stream, reply[:]); err != nil || string(reply[:]) != "ok" || b.streams.Load() != 1 || a.streams.Load() != 0 || backup.streams.Load() != 0 {
		t.Fatal("second group stream", err)
	}
	for _, node := range []*spaTestNode{a, backup, b} {
		node.udp.SetReadDeadline(time.Now().Add(time.Second))
		if n, _, err := node.udp.ReadFrom(make([]byte, 2048)); err != nil || n == 0 {
			t.Fatal("missing per-node UDP", err)
		}
		if node.pings.Load() == 0 || node.hellos.Load() < 3 || node.missing.Load() != 0 {
			t.Fatalf("node %s pings=%d hellos=%d missing=%d", node.address, node.pings.Load(), node.hellos.Load(), node.missing.Load())
		}
	}

	// Changing the line of an existing region also changes future TCP dials.
	// Preserve its resource grants and check the new node before switching.
	refresh.Store(true)
	if err := c.KeepAlive(ctx); err != nil {
		t.Fatal(err)
	}
	if nodes := c.d.nodeSnapshot(); nodes[b.address] || !nodes[replacement.address] || len(nodes) != 3 {
		t.Fatal("did not replace node list")
	}
	replacement.udp.SetReadDeadline(time.Now().Add(time.Second))
	if n, _, err := replacement.udp.ReadFrom(make([]byte, 2048)); err != nil || n == 0 {
		t.Fatal("missing UDP for new node", err)
	}
	wait, stop := context.WithTimeout(ctx, 3*time.Second)
	defer stop()
	for {
		next, err := c.core.DialTCP(wait, &net.TCPAddr{IP: net.ParseIP("198.51.100.5"), Port: 443})
		if err == nil {
			next.Close()
			break
		}
		if wait.Err() != nil {
			t.Fatal("replacement line unavailable", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if replacement.streams.Load() != 1 || replacement.pings.Load() == 0 || replacement.missing.Load() != 0 || b.streams.Load() != 1 {
		t.Fatal("replacement was not verified or old node still in use")
	}
}
