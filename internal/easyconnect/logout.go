package easyconnect

import (
	"context"
	"errors"
	"net/http"
	"time"

	diag "uneasyconnect/internal/diagnostic"
)

// Logout is for an explicit disconnect after successful authentication. Call
// after closing the tunnel. Close itself stays local for retries and probes.
func (c *Client) Logout(parent context.Context) error {
	if !validSession(c.session) {
		return nil
	}
	defer func() { c.session = "" }()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), min(2*time.Second, c.timeout))
	defer cancel()
	reply, err := c.request(ctx, http.MethodPost, "/por/logout.csp", nil)
	if err == nil && reply["ErrorCode"] != "1" {
		err = errors.New("EasyConnect VPN 服务器未确认注销")
	}
	diag.Printf(ctx, "easyconnect.logout result=%s", diag.Result(err))
	return err
}
