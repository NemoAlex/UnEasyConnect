package easyconnect

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"
)

func TestLogout(t *testing.T) {
	for _, mode := range []string{"success", "denied", "timeout", "close"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			posts := 0
			c := &Client{server: "test.invalid", session: "latest", timeout: 50 * time.Millisecond}
			c.http = &http.Client{Transport: smsTransport(func(r *http.Request) (*http.Response, error) {
				posts++
				if r.Method != "POST" || r.URL.RequestURI() != "/por/logout.csp" || r.Header.Get("Cookie") != "TWFID=latest" || r.Context().Err() != nil {
					t.Fatal("invalid logout request")
				}
				if mode == "timeout" {
					<-r.Context().Done()
					return nil, r.Context().Err()
				}
				if mode == "denied" {
					return smsResponse("<Auth><ErrorCode>0</ErrorCode></Auth>"), nil
				}
				return smsResponse("<Auth><ErrorCode>1</ErrorCode></Auth>"), nil
			})}
			if mode == "close" {
				c.Close()
				if posts != 0 {
					t.Fatal("implicit logout")
				}
				return
			}
			err := c.Logout(ctx)
			if (err == nil) != (mode == "success") || mode == "timeout" && !errors.Is(err, context.DeadlineExceeded) {
				t.Fatal(err)
			}
			if c.session != "" || c.Logout(ctx) != nil || posts != 1 {
				t.Fatal("repeated logout")
			}
		})
	}
}
