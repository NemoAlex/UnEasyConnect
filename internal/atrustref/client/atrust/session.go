package atrust

import (
	"encoding/hex"
	"errors"

	"uneasyconnect/internal/atrustref/client/atrust/auth"
)

func (c *Client) sessionSID() (string, error) {
	c.sessionMu.RLock()
	defer c.sessionMu.RUnlock()
	return c.SID, c.sessionErr
}

// UpdateSession publishes a single generation to both tunnel types.
// A cookie-only update keeps the existing signing context.
func (c *Client) UpdateSession(sid, key string) {
	c.sessionMu.Lock()
	defer c.sessionMu.Unlock()
	c.SID, c.sessionErr = sid, nil
	if key != "" {
		c.SignKey = key
	}
}

func (c *Client) tunnelSession() (string, []byte, error) {
	c.sessionMu.RLock()
	defer c.sessionMu.RUnlock()
	if c.sessionErr != nil {
		return "", nil, c.sessionErr
	}
	key, err := hex.DecodeString(c.SignKey)
	if err != nil {
		return "", nil, errors.New("invalid tunnel signing context")
	}
	return c.SID, key, nil
}

func (c *Client) InvalidateSession() {
	c.sessionMu.Lock()
	c.SID, c.SignKey, c.sessionErr = "", "", auth.ErrSessionInvalid
	c.sessionMu.Unlock()
}

// Tunnel setup consumes the adapter's authenticated session. A gateway that
// supplied no tunnel key still needs the per-session fallback key.
func (c *Client) prepareTunnelSession() error {
	c.sessionMu.Lock()
	defer c.sessionMu.Unlock()
	if c.sessionErr != nil {
		return c.sessionErr
	}
	if c.SID == "" || c.DeviceID == "" {
		return auth.ErrSessionInvalid
	}
	if c.SignKey == "" {
		c.SignKey = randHex(64)
	}
	return nil
}
