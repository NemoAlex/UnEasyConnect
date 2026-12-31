package atrust

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"

	"uneasyconnect/internal/atrustref/client/atrust/auth"
)

type unexpectedTunnelDialer struct{ t *testing.T }

func (d unexpectedTunnelDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	d.t.Error("tunnel setup attempted to dial without a valid session and resources")
	return nil, errors.New("unexpected dial")
}

func (unexpectedTunnelDialer) ExcludeIP(net.IP) {}

func TestTunnelSetupRequiresAuthenticatedResources(t *testing.T) {
	valid := SessionOptions{SID: "sid", DeviceID: "device"}
	for _, tc := range []struct {
		name        string
		session     SessionOptions
		expired     bool
		noResources bool
	}{
		{name: "missing SID", session: SessionOptions{DeviceID: "device"}},
		{name: "missing device", session: SessionOptions{SID: "sid"}},
		{name: "expired", session: valid, expired: true},
		{name: "missing resources", session: valid, noResources: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := NewClient(ClientOptions{Session: tc.session, UnderlayDialer: unexpectedTunnelDialer{t}})
			defer c.Close()
			if tc.expired {
				c.InvalidateSession()
			}
			opts := SetupOptions{ServerAddress: "vpn.example", ServerPort: 443}
			if !tc.noResources {
				opts.ResourceData = []byte("{}")
			}
			err := c.SetupContext(t.Context(), opts)
			if err == nil || (!tc.noResources && !errors.Is(err, auth.ErrSessionInvalid)) {
				t.Fatalf("unexpected setup result: %v", err)
			}
		})
	}
}

func TestPrepareTunnelSessionPreservesSigningKey(t *testing.T) {
	c := &Client{SID: "sid", DeviceID: "device"}
	if err := c.prepareTunnelSession(); err != nil {
		t.Fatal(err)
	}
	key := c.SignKey
	if len(key) != 64 {
		t.Fatal("missing fallback signing key")
	}
	for _, next := range []string{"", "01"} {
		c.UpdateSession("new", next)
		if next != "" {
			key = next
		}
		if err := c.prepareTunnelSession(); err != nil || c.SignKey != key {
			t.Fatalf("unexpected signing key change during setup: %v", err)
		}
	}
}

func TestTunnelSessionRotation(t *testing.T) {
	c := &Client{}
	c.UpdateSession("first", "01")
	// A live L3 connection must see updates just like a new TCP stream.
	info := clientInfo{session: c.tunnelSession}
	check := func(sid string, key byte) {
		t.Helper()
		for _, read := range []func() (string, []byte, error){c.tunnelSession, info.currentSession} {
			got, k, err := read()
			if err != nil || got != sid || len(k) != 1 || k[0] != key {
				t.Fatal("inconsistent session after refresh")
			}
		}
	}
	check("first", 1)
	c.UpdateSession("cookie-only", "")
	check("cookie-only", 1)
	c.UpdateSession("second", "02")
	check("second", 2)
	c.InvalidateSession()
	if sid, k, err := info.currentSession(); !errors.Is(err, auth.ErrSessionInvalid) || sid != "" || k != nil || c.SignKey != "" {
		t.Fatal("invalid session still usable")
	}
}

func TestTunnelSessionAtomic(t *testing.T) {
	c := &Client{}
	c.UpdateSession("a", "01")
	var wg sync.WaitGroup
	wg.Go(func() {
		for range 1000 {
			c.UpdateSession("b", "02")
			c.UpdateSession("a", "01")
		}
	})
	defer wg.Wait()
	for range 1000 {
		sid, k, err := c.tunnelSession()
		if err != nil || len(k) != 1 || !(sid == "a" && k[0] == 1 || sid == "b" && k[0] == 2) {
			t.Fatal("mixed session generations")
		}
	}
}
