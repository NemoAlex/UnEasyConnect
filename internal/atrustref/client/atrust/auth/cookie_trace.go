package auth

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	diag "uneasyconnect/internal/diagnostic"
)

// Cookie names can contain account or gateway identifiers. Only known names
// are public. Assign other names short aliases local to this Session.
type cookieTrace struct {
	mu    sync.Mutex
	names []string
}

func (t *cookieTrace) label(name string) string {
	switch name {
	case "sid", "sid.sig", "sid-legacy", "sid-legacy.sig", "lang", "straceid", "straceid.sig":
		return name
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for i, n := range t.names {
		if n == name {
			return "other" + strconv.Itoa(i+1)
		}
	}
	if len(t.names) >= 16 || len(name) > 128 {
		return "other"
	}
	t.names = append(t.names, strings.Clone(name))
	return "other" + strconv.Itoa(len(t.names))
}

// Compare against the actual request, not the jar, which net/http has
// already updated. A Set-Cookie is an instruction, not proof of storage.
func (s *Session) traceCookies(resp *http.Response) {
	if !diag.Enabled(s.ctx) || resp == nil || resp.Request == nil || resp.Request.URL == nil {
		return
	}
	u := resp.Request.URL
	if u.Scheme != "https" || u.Host != s.baseHost {
		return
	}
	endpoint := diag.Endpoint(u.Path)
	switch endpoint {
	case "public/authConfig", "auth/psw", "public/checkCode", "auth/authCheck", "auth/accessCheck",
		"/controller/v1/public/endpointStrategy", "/controller/v1/public/reportEnv", "user/onlineInfo", "user/logout":
	default:
		return
	}
	sent := resp.Request.Cookies()
	set := resp.Cookies()
	now := time.Now()
	var outgoing, updates []string
	for _, c := range sent[:min(16, len(sent))] {
		outgoing = append(outgoing, s.cookieTrace.label(c.Name))
	}
	for _, c := range set[:min(16, len(set))] {
		label := s.cookieTrace.label(c.Name)
		lifetime := "session"
		switch {
		case c.MaxAge < 0 || c.MaxAge == 0 && !c.Expires.IsZero() && !c.Expires.After(now):
			updates = append(updates, label+":delete")
			continue
		case c.MaxAge > 0:
			lifetime = strconv.Itoa(c.MaxAge) + "s"
		case !c.Expires.IsZero():
			lifetime = fmt.Sprintf("%ds", c.Expires.Unix()-now.Unix())
		}
		change := "new"
		for _, old := range sent {
			if old.Name == c.Name {
				change = "changed"
				if old.Value == c.Value {
					change = "same"
					break
				}
			}
		}
		updates = append(updates, label+":"+change+":"+lifetime)
	}
	diag.Printf(s.ctx, "atrust.cookies endpoint=%s sent=%d[%s] set=%d[%s]",
		endpoint, len(sent), strings.Join(outgoing, ","), len(set), strings.Join(updates, ","))
}
