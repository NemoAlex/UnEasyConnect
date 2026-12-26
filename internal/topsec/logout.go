package topsec

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
)

// Logout explicitly invalidates this authenticated session at the gateway.
// It never retries or logs the server body. Close alone only releases sockets.
func (c *Client) Logout(ctx context.Context) error {
	session := c.session
	if session == "" {
		session = c.pendingSession
	}
	if c.closed || session == "" {
		return nil
	}
	if c.tunnel != nil {
		_ = c.tunnel.send(Frame{Type: 13, Version: 1})
		c.tunnel.Close()
	}
	c.authHTTP.Jar.SetCookies(c.authEndpoint, []*http.Cookie{{Name: sessionCookie, Value: session, Path: "/", Secure: true}, {Name: "proxy_type", Value: "0", Path: "/", Secure: true}})
	b, headers, err := c.authRequestWithHeaders(ctx, c.authEndpoint, "/vone/login/logout", url.Values{})
	if err != nil {
		return err
	}
	if value := headers.Get("X-sv-ret"); value != "" {
		code, err := strconv.Atoi(value)
		if err != nil {
			return errors.New("invalid TopSAP logout status header")
		}
		if code != 0 {
			return &AuthError{Code: code}
		}
		c.session, c.pendingSession = "", ""
		c.loginInfo = nil
		return nil
	}
	var result struct {
		Ret *int `json:"Ret"`
	}
	if json.Unmarshal(b, &result) != nil || result.Ret == nil {
		return errors.New("invalid TopSAP logout response")
	}
	if *result.Ret != 0 {
		return &AuthError{Code: *result.Ret}
	}
	c.session, c.pendingSession = "", ""
	c.loginInfo = nil
	return nil
}
