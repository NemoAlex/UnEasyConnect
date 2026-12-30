package auth

import (
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"
)

const (
	maxStoredCookies   = 64
	maxCookieNameLen   = 256
	maxCookieValueLen  = 4096
	maxCookiePathLen   = 512
	maxCookieDomainLen = 256
)

// IsSessionAuthCookie reports whether name is one of the active login session
// cookies that the official aTrust client explicitly removes on logout
// (Util.clearCookies: sid, sid.sig, sid-legacy, sid-legacy.sig).
// These credentials are never persisted across sessions.
func IsSessionAuthCookie(name string) bool {
	switch name {
	case "sid", "sid.sig", "sid-legacy", "sid-legacy.sig":
		return true
	}
	return false
}

// StoredCookie represents a gateway-scoped non-session-auth HTTP cookie tracked
// across logins, mirroring the official Electron client's session.defaultSession
// after Util.clearCookies clears sid/sid.sig/sid-legacy/sid-legacy.sig.
type StoredCookie struct {
	Name       string    `json:"name"`
	Value      string    `json:"value"`
	Domain     string    `json:"domain,omitempty"`
	HostOnly   bool      `json:"host_only,omitempty"`
	Path       string    `json:"path,omitempty"`
	Expires    time.Time `json:"expires,omitempty"`
	Persistent bool      `json:"persistent,omitempty"`
	Secure     bool      `json:"secure,omitempty"`
	HttpOnly   bool      `json:"http_only,omitempty"`
}

type cookieKey struct {
	domain string
	path   string
	name   string
}

type gatewayCookieJar struct {
	jar      *cookiejar.Jar
	baseHost string

	mu       sync.Mutex
	now      func() time.Time
	entries  map[cookieKey]StoredCookie
	restored map[string]bool
	// Tombstones survive a subsequent Set-Cookie for the same key. A failed
	// login may only remove previously saved data, never replace it.
	revoked   map[cookieKey]bool
	revokeAll bool
}

func newGatewayCookieJar(baseHost string) *gatewayCookieJar {
	jar, _ := cookiejar.New(&cookiejar.Options{PublicSuffixList: publicsuffix.List})
	return &gatewayCookieJar{
		jar:      jar,
		baseHost: baseHost,
		now:      time.Now,
		entries:  make(map[cookieKey]StoredCookie),
	}
}

func (g *gatewayCookieJar) SetCookies(u *url.URL, cookies []*http.Cookie) {
	if u == nil || len(cookies) == 0 {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.jar.SetCookies(u, cookies)
	if !sameGateway(u, g.baseHost) {
		return
	}
	reqHost := strings.ToLower(u.Hostname())
	if reqHost == "" {
		return
	}

	now := g.now().UTC()
	for _, c := range cookies {
		if c == nil || !validCookieName(c.Name) || IsSessionAuthCookie(c.Name) {
			continue
		}
		domain, hostOnly, ok := normalizeCookieDomain(reqHost, c.Domain)
		if !ok {
			continue
		}
		path := normalizeCookiePath(u.Path, c.Path)
		if len(path) > maxCookiePathLen || hasControlChars(path) {
			continue
		}
		key := cookieKey{domain: domain, path: path, name: c.Name}
		if c.MaxAge < 0 || (c.MaxAge == 0 && !c.Expires.IsZero() && !c.Expires.After(now)) {
			g.revokeLocked(key)
			continue
		}
		if !validCookieValue(c.Value) || int64(c.MaxAge) > int64((1<<63-1)/time.Second) || c.Partitioned {
			g.revokeLocked(key)
			continue
		}
		sc := StoredCookie{
			Name:     c.Name,
			Value:    c.Value,
			Domain:   domain,
			HostOnly: hostOnly,
			Path:     path,
			Secure:   c.Secure,
			HttpOnly: c.HttpOnly,
		}
		if c.MaxAge > 0 {
			sc.Persistent = true
			sc.Expires = now.Add(time.Duration(c.MaxAge) * time.Second).UTC()
		} else if !c.Expires.IsZero() {
			sc.Persistent = true
			sc.Expires = c.Expires.UTC()
		}
		g.putLocked(key, sc, now)
	}
}

func (g *gatewayCookieJar) revokeLocked(key cookieKey) {
	delete(g.entries, key)
	if g.revokeAll {
		return
	}
	if g.revoked == nil {
		g.revoked = make(map[cookieKey]bool)
	}
	if len(g.revoked) >= maxStoredCookies && !g.revoked[key] {
		g.revokeAll = true
		g.revoked = nil
		return
	}
	g.revoked[key] = true
}

func (g *gatewayCookieJar) unrevoked(original []StoredCookie) []StoredCookie {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.revokeAll {
		return nil
	}
	if len(g.revoked) == 0 {
		return original
	}
	return slices.DeleteFunc(slices.Clone(original), func(c StoredCookie) bool {
		return g.revoked[cookieKey{domain: c.Domain, path: c.Path, name: c.Name}]
	})
}

func (g *gatewayCookieJar) Cookies(u *url.URL) []*http.Cookie {
	if sameGateway(u, g.baseHost) {
		return g.jar.Cookies(u)
	}
	// The HTTP jar ignores ports and can match sibling hosts. Do not
	// disclose restored names to a separate certificate-auth endpoint.
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.DeleteFunc(g.jar.Cookies(u), func(c *http.Cookie) bool {
		return g.restored[c.Name]
	})
}

func (g *gatewayCookieJar) Load(cookies []StoredCookie) {
	if len(cookies) == 0 {
		return
	}
	reqHost := strings.ToLower((&url.URL{Host: g.baseHost}).Hostname())
	if reqHost == "" {
		return
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	if g.revokeAll {
		return
	}
	now := g.now().UTC()
	for _, sc := range cookies {
		if !validCookieName(sc.Name) || !validCookieValue(sc.Value) || IsSessionAuthCookie(sc.Name) {
			continue
		}
		if sc.Persistent && (sc.Expires.IsZero() || !sc.Expires.After(now)) {
			continue
		}
		if sc.Domain == "" {
			continue
		}
		rawDomain := sc.Domain
		if sc.HostOnly {
			if !strings.EqualFold(rawDomain, strings.TrimSuffix(reqHost, ".")) {
				continue
			}
			rawDomain = ""
		}
		domain, hostOnly, ok := normalizeCookieDomain(reqHost, rawDomain)
		if !ok || domain != sc.Domain || hostOnly != sc.HostOnly {
			continue
		}
		path := sc.Path
		if path == "" || path[0] != '/' || len(path) > maxCookiePathLen || hasControlChars(path) {
			continue
		}
		normalized := StoredCookie{
			Name:       sc.Name,
			Value:      sc.Value,
			Domain:     domain,
			HostOnly:   hostOnly,
			Path:       path,
			Persistent: sc.Persistent,
			Secure:     sc.Secure,
			HttpOnly:   sc.HttpOnly,
		}
		hc := &http.Cookie{
			Name:     normalized.Name,
			Value:    normalized.Value,
			Path:     normalized.Path,
			Secure:   normalized.Secure,
			HttpOnly: normalized.HttpOnly,
		}
		if !normalized.HostOnly {
			hc.Domain = normalized.Domain
		}
		if normalized.Persistent {
			normalized.Expires = sc.Expires.UTC()
			hc.Expires = normalized.Expires
		}
		key := cookieKey{domain: normalized.Domain, path: normalized.Path, name: normalized.Name}
		// Discovery might have already updated or cleared this key.
		if _, exists := g.entries[key]; exists || g.revoked[key] {
			continue
		}
		if g.putLocked(key, normalized, now) {
			if g.restored == nil {
				g.restored = make(map[string]bool)
			}
			g.restored[hc.Name] = true
			target := &url.URL{Scheme: "https", Host: g.baseHost, Path: normalized.Path}
			g.jar.SetCookies(target, []*http.Cookie{hc})
		}
	}
}

func (g *gatewayCookieJar) Export(persistentOnly bool) []StoredCookie {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now().UTC()
	out := make([]StoredCookie, 0, len(g.entries))
	for key, sc := range g.entries {
		if IsSessionAuthCookie(sc.Name) {
			delete(g.entries, key)
			continue
		}
		if sc.Persistent && (sc.Expires.IsZero() || !sc.Expires.After(now)) {
			delete(g.entries, key)
			continue
		}
		if persistentOnly && !sc.Persistent {
			continue
		}
		out = append(out, sc)
	}
	SortStoredCookies(out)
	return out
}

func (g *gatewayCookieJar) putLocked(key cookieKey, sc StoredCookie, now time.Time) bool {
	if _, exists := g.entries[key]; !exists && len(g.entries) >= maxStoredCookies {
		for k, existing := range g.entries {
			if existing.Persistent && !existing.Expires.After(now) {
				delete(g.entries, k)
			}
		}
		if len(g.entries) >= maxStoredCookies {
			return false
		}
	}
	g.entries[key] = sc
	return true
}

// SortStoredCookies orders cookies deterministically by domain, path and name.
func SortStoredCookies(cookies []StoredCookie) {
	slices.SortFunc(cookies, func(a, b StoredCookie) int {
		if c := strings.Compare(a.Domain, b.Domain); c != 0 {
			return c
		}
		if c := strings.Compare(a.Path, b.Path); c != 0 {
			return c
		}
		return strings.Compare(a.Name, b.Name)
	})
}

func normalizeCookieDomain(reqHost, rawDomain string) (domain string, hostOnly bool, ok bool) {
	reqHost = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(reqHost), "."))
	if reqHost == "" || len(reqHost) > maxCookieDomainLen || hasControlChars(reqHost) {
		return "", false, false
	}
	if rawDomain == "" {
		return reqHost, true, true
	}
	// Match net/http/cookiejar: IP literals must match exactly, and an
	// explicitly empty domain after stripping a leading dot is invalid.
	if strings.Contains(reqHost, ":") || net.ParseIP(reqHost) != nil {
		return reqHost, true, rawDomain == reqHost
	}
	rawDomain = strings.TrimPrefix(rawDomain, ".")
	if rawDomain == "" || rawDomain[0] == '.' || len(rawDomain) > maxCookieDomainLen || strings.HasSuffix(rawDomain, ".") {
		return "", false, false
	}
	for i := range len(rawDomain) {
		if rawDomain[i] <= 0x20 || rawDomain[i] >= 0x7f {
			return "", false, false
		}
	}
	rawDomain = strings.ToLower(rawDomain)
	if reqHost != rawDomain && !strings.HasSuffix(reqHost, "."+rawDomain) {
		return "", false, false
	}
	// RFC 6265 §5.3 step 5: reject cookies scoped to a public suffix unless
	// the Domain attribute equals the request host (in which case treat as host-only).
	if ps, _ := publicsuffix.PublicSuffix(rawDomain); ps == rawDomain {
		if rawDomain == reqHost {
			return reqHost, true, true
		}
		return "", false, false
	}
	return rawDomain, false, true
}

func normalizeCookiePath(reqPath, cookiePath string) string {
	if cookiePath != "" && cookiePath[0] == '/' {
		return cookiePath
	}
	if reqPath == "" || reqPath[0] != '/' {
		return "/"
	}
	i := strings.LastIndexByte(reqPath, '/')
	if i <= 0 {
		return "/"
	}
	return reqPath[:i]
}

func validCookieName(name string) bool {
	if name == "" || len(name) > maxCookieNameLen {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c <= 0x20 || c >= 0x7f || strings.IndexByte("()<>@,;:\\\"/[]?={}", c) >= 0 {
			return false
		}
	}
	return true
}

func validCookieValue(value string) bool {
	if len(value) > maxCookieValueLen {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c < 0x20 || c >= 0x7f || c == ';' || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}

func hasControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}
