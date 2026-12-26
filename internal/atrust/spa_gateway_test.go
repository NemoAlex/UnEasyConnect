package atrust

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"uneasyconnect/internal/atrustspa"
	"uneasyconnect/internal/easyconnect"
)

// Resolve the test certificate's hostname entirely on loopback. A and AAAA
// requests are separate; count only lookups of the two IPv4 addresses.
func spaTestDNS(t *testing.T, queries *atomic.Int32) *net.Resolver {
	t.Helper()
	server, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	go func() {
		var buf [2048]byte
		for {
			n, peer, err := server.ReadFrom(buf[:])
			if err != nil {
				return
			}
			var msg dnsmessage.Message
			if msg.Unpack(buf[:n]) != nil || len(msg.Questions) != 1 {
				continue
			}
			q := msg.Questions[0]
			msg.Response, msg.RecursionAvailable = true, true
			if q.Type == dnsmessage.TypeA {
				queries.Add(1)
				for _, suffix := range []byte{1, 2} {
					msg.Answers = append(msg.Answers, dnsmessage.Resource{
						Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class},
						Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, suffix}},
					})
				}
			}
			reply, err := msg.Pack()
			if err == nil {
				server.WriteTo(reply, peer)
			}
		}
	}()
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, server.LocalAddr().String())
	}}
}

func TestSPAGatewayPinsEachAttemptAndKeepsTLSName(t *testing.T) {
	const gateway = "example.com:8443"
	var requests, queries atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Host != gateway || r.TLS.ServerName != "example.com" || r.URL.Path != "/public/manifest" {
			t.Error("gateway identity changed")
		}
		io.WriteString(w, `{"code":0,"data":{"server":"aTrust"}}`)
	}))
	defer srv.Close()
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	client, err := New(easyconnect.Options{Server: "https://" + gateway, Dialer: &net.Dialer{Resolver: spaTestDNS(t, &queries)}, RootCAs: roots, Timeout: 3 * time.Second}, "", "device")
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	// The first address fails every TCP attempt. Route the second one to
	// the local HTTPS server only after its own UDP knock.
	var mu sync.Mutex
	knocked := map[string]bool{}
	var first string
	base := func(ctx context.Context, network, address string) (net.Conn, error) {
		mu.Lock()
		defer mu.Unlock()
		if address != "192.0.2.1:8443" && address != "192.0.2.2:8443" {
			t.Errorf("unresolved or unexpected target %q", address)
			return nil, errors.New("unexpected target")
		}
		if network == "udp" {
			knocked[address] = true
			return (&net.Dialer{}).DialContext(ctx, network, udp.LocalAddr().String())
		}
		if !knocked[address] {
			t.Error("TCP dial without matching UDP destination")
		}
		if first == "" {
			first = address
		}
		if address == first {
			return nil, errors.New("test line unavailable")
		}
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}
	client.d.spaGateway = gateway
	client.d.spa, err = atrustspa.New(gateway, "AbC1-xyZ2-XpQr", "device", base)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	session := client.newSession(ctx)
	defer session.Close()
	if _, err := session.ServerVersionInfo(); err != nil {
		t.Fatal(err)
	}
	if queries.Load() != 1 || requests.Load() != 1 {
		t.Fatalf("DNS lookups=%d, manifest requests=%d", queries.Load(), requests.Load())
	}
}

func TestSPADisabledUsesOriginalDialer(t *testing.T) {
	const gateway = "gateway.example:443"
	plain := new(spaRouteRecorder)
	d := &transport{Dialer: plain}
	d.DialContext(t.Context(), "tcp", gateway)
	d.DialNodeContext(t.Context(), "tcp", "node.example:441", "node.example:441")
	if !slices.Equal(plain.targets, []string{gateway, "node.example:441"}) {
		t.Fatal("SPA disabled changed hostname or dial count", plain.targets)
	}
}

func TestSPAGatewayFamilyAndCancellation(t *testing.T) {
	v4 := netip.MustParseAddrPort("192.0.2.1:443")
	v6 := netip.MustParseAddrPort("[2001:db8::1]:443")
	rec := new(spaRouteRecorder)
	d := transport{spa: rec}
	d.dialSPAGateway(t.Context(), "tcp6", []netip.AddrPort{v4, v6})
	d.dialSPAGateway(t.Context(), "tcp4", []netip.AddrPort{v6, v4})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := d.dialSPAGateway(ctx, "tcp", []netip.AddrPort{v4, v6}); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled gateway attempted fallback")
	}
	if !slices.Equal(rec.targets, []string{v6.String(), v4.String()}) {
		t.Fatal("address family mismatch or dial after cancellation", rec.targets)
	}
}
