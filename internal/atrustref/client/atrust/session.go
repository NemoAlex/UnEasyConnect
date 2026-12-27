package atrust

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"uneasyconnect/internal/atrustref/client/atrust/auth"
	"uneasyconnect/internal/atrustref/log"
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

func (c *Client) startSessionRefresh(sess *auth.Session, data auth.ClientAuthData, save func([]byte) error, interval time.Duration) {
	c.refreshDone = make(chan struct{})
	go func() {
		defer close(c.refreshDone)
		timer := time.NewTimer(interval)
		defer timer.Stop()
		for {
			select {
			case <-c.lifecycleCtx.Done():
				return
			case <-timer.C:
			}
			snapshot, err := sess.Refresh(c.lifecycleCtx)
			if c.lifecycleCtx.Err() != nil {
				return
			}
			if errors.Is(err, auth.ErrSessionInvalid) {
				c.InvalidateSession()
				return
			}
			if err != nil {
				log.Printf("aTrust authConfig refresh failed: %v", err)
				timer.Reset(min(interval, time.Minute))
				continue
			}
			oldSID, _ := c.sessionSID()
			c.UpdateSession(snapshot.SID, sess.TunnelKey())
			log.Printf("aTrust session refreshed (SID changed: %t)", oldSID != snapshot.SID)
			data.Cookies = snapshot.Cookies
			if save != nil {
				encoded, err := json.Marshal(data)
				if err == nil {
					err = save(encoded)
				}
				if err != nil {
					log.Printf("Failed to save refreshed aTrust cookies: %v", err)
				}
			}
			timer.Reset(interval)
		}
	}()
}
