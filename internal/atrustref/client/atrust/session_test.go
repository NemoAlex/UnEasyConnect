package atrust

import (
	"errors"
	"sync"
	"testing"

	"uneasyconnect/internal/atrustref/client/atrust/auth"
)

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
