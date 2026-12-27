package atrustspa

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"
)

func TestSPAActivationGeneration(t *testing.T) {
	const code = "111111111c"
	if ActivationID(code) != "11111" {
		t.Fatal("missing activation ID")
	}
	for _, invalid := range []string{"111111111a", "111111111C", "111110111c", "111111111-"} {
		if _, err := CodeForGateway("vpn.example:443", invalid); err == nil {
			t.Error("invalid activation code accepted")
		}
	}
	d, err := New("vpn.example:443", code, "device", nil)
	if err != nil {
		t.Fatal(err)
	}
	first := d.current.Load()
	if err := d.InstallIssuedSeed("test-issued-code-value"); err != nil {
		t.Fatal(err)
	}
	second := d.current.Load()
	if !first.retired.Load() || first == second {
		t.Fatal("initial dialer still active")
	}
	for _, tc := range []struct {
		d   *spaDialer
		tag string
	}{{first, "11111:1"}, {second, "11111:0"}} {
		packet, err := buildSPAUDPMessage(tc.d.seedRaw, "device", "hostname")
		if err != nil || !bytes.Contains(packet, []byte(tc.tag)) {
			t.Error("wrong UDP seed type")
		}
		ext, err := spaTLSClientHelloExtensionDataAt(tc.d.seedRaw, time.Unix(86400, 0))
		if err != nil || !bytes.Contains(ext, []byte(tc.tag)) {
			t.Error("wrong TLS seed type")
		}
	}
	if d.InstallIssuedSeed("test-issued-code-value") == nil {
		t.Fatal("repeated exchange accepted")
	}
}

func TestSPAResourceRetryUsesSameKnockPort(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var mu sync.Mutex
	var calls []string
	tries := 0
	d, err := New("vpn.example:443", "AbC1-xyZ2-XpQr", "device", func(_ context.Context, network, address string) (net.Conn, error) {
		mu.Lock()
		defer mu.Unlock()
		calls = append(calls, network+" "+address)
		if network == "udp" {
			return discardPacket{}, nil
		}
		tries++
		if tries == 1 {
			return nil, errors.New("retry")
		}
		return discardPacket{}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := d.DialResourceContext(ctx, netip.MustParseAddrPort("192.0.2.2:8443"), 1441)
	cancel()
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(calls, []string{"udp 192.0.2.2:1441", "tcp 192.0.2.2:8443", "udp 192.0.2.2:1441", "tcp 192.0.2.2:8443"}) {
		t.Fatal(calls)
	}
}
