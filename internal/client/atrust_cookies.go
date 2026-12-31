package client

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"uneasyconnect/internal/atrust"
	"uneasyconnect/internal/atrustref/client/atrust/auth"
	diag "uneasyconnect/internal/diagnostic"
)

type cookieData struct {
	Binding string              `json:"binding"`
	Entries []auth.StoredCookie `json:"entries"`
}

func (d *cookieData) equal(other *cookieData) bool {
	return d == other || d != nil && other != nil && d.Binding == other.Binding && slices.Equal(d.Entries, other.Entries)
}

const (
	aTrustCookieVersion     = "UEC-COOKIE3"
	maxATrustCookieFileSize = 64 << 10
)

type aTrustCookieScope struct {
	profile string
	binding [sha256.Size]byte
}

type aTrustCookieStore struct {
	manager *Manager
	scope   aTrustCookieScope
	now     func() time.Time

	mu       sync.Mutex
	checked  bool
	original *cookieData // A concurrent device or SPA update must not invalidate this snapshot.
}

func canonicalATrustGateway(server string) string {
	u, err := url.Parse(server)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return ""
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return ""
	}
	return net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}

func openATrustCookieStore(manager *Manager, profile, server, device, user, domain, method string) atrust.CookieStore {
	gateway := canonicalATrustGateway(server)
	if gateway == "" || device == "" || strings.TrimSpace(user) == "" || method == "" || profile == "" {
		return nil
	}
	abs, err := filepath.Abs(profile)
	if err != nil {
		return nil
	}
	// Bind the saved cookies and process cache to exactly the same identity.
	// An empty domain here means a selected default domain, never a wildcard.
	data, _ := json.Marshal([]string{aTrustCookieVersion, abs, gateway, device, user, domain, method})
	return &aTrustCookieStore{
		manager: manager,
		scope:   aTrustCookieScope{profile: abs, binding: sha256.Sum256(data)},
		now:     time.Now,
	}
}

func (s *aTrustCookieStore) Load(ctx context.Context) []auth.StoredCookie {
	s.mu.Lock()
	now := s.now().UTC()
	diskCookies, err := s.loadDisk(now)
	if err != nil {
		diag.Printf(ctx, "atrust.cookie_store action=load result=error")
	}
	var sessionCookies []auth.StoredCookie
	if s.manager != nil {
		sessionCookies = s.manager.loadATrustSessionCookies(s.scope)
	}
	s.mu.Unlock()

	if len(diskCookies) == 0 && len(sessionCookies) == 0 {
		return nil
	}
	merged := make([]auth.StoredCookie, 0, len(diskCookies)+len(sessionCookies))
	type key struct{ domain, path, name string }
	seen := make(map[key]bool, len(diskCookies))
	for _, c := range diskCookies {
		k := key{domain: c.Domain, path: c.Path, name: c.Name}
		if !seen[k] {
			seen[k] = true
			merged = append(merged, c)
		}
	}
	addedSession := 0
	for _, c := range sessionCookies {
		if auth.IsSessionAuthCookie(c.Name) || c.Persistent {
			continue
		}
		k := key{domain: c.Domain, path: c.Path, name: c.Name}
		if !seen[k] {
			seen[k] = true
			merged = append(merged, c)
			addedSession++
		}
	}
	if len(diskCookies) > 0 || addedSession > 0 {
		diag.Printf(ctx, "atrust.cookie_store action=load persistent=%d session=%d", len(diskCookies), addedSession)
	}
	return merged
}

func (s *aTrustCookieStore) Save(ctx context.Context, cookies []auth.StoredCookie) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now().UTC()
	var persistent, session []auth.StoredCookie
	for _, c := range cookies {
		if auth.IsSessionAuthCookie(c.Name) {
			continue
		}
		if c.Persistent {
			if c.Expires.IsZero() || !c.Expires.After(now) {
				continue
			}
			c.Expires = c.Expires.UTC()
			persistent = append(persistent, c)
		} else {
			c.Expires = time.Time{}
			session = append(session, c)
		}
	}
	auth.SortStoredCookies(persistent)
	auth.SortStoredCookies(session)

	sessionChanged := false
	if s.manager != nil {
		sessionChanged = s.manager.saveATrustSessionCookies(s.scope, session)
	}

	diskChanged, saved, diskErr := s.saveDisk(persistent, now)
	if diskChanged || sessionChanged || diskErr != nil || saved < len(persistent) {
		diag.Printf(ctx, "atrust.cookie_store action=save persistent=%d session=%d dropped=%d result=%s", saved, len(session), len(persistent)-saved, diag.Result(diskErr))
	}
}

func (s *aTrustCookieStore) loadDisk(now time.Time) ([]auth.StoredCookie, error) {
	d, err := loadLocalData(s.scope.profile, false)
	s.checked, s.original = err == nil, d.Cookies
	if err != nil || d.Cookies == nil || d.Cookies.Binding != hex.EncodeToString(s.scope.binding[:]) {
		return nil, err
	}
	var out []auth.StoredCookie
	for _, c := range d.Cookies.Entries {
		if !auth.IsSessionAuthCookie(c.Name) && c.Persistent && c.Expires.After(now) {
			c.Expires = c.Expires.UTC()
			out = append(out, c)
		}
	}
	return out, nil
}

func (s *aTrustCookieStore) saveDisk(cookies []auth.StoredCookie, now time.Time) (bool, int, error) {
	if !s.checked {
		if _, err := s.loadDisk(now); err != nil {
			return false, 0, err
		}
	}
	binding := hex.EncodeToString(s.scope.binding[:])
	// Keep a deterministic prefix of the sorted cookies within the budget.
	var next *cookieData
	for len(cookies) > 0 {
		candidate := &cookieData{Binding: binding, Entries: cookies}
		buf, err := json.Marshal(candidate)
		if err != nil {
			return false, 0, err
		}
		if len(buf) <= maxATrustCookieFileSize {
			next = candidate
			break
		}
		cookies = cookies[:len(cookies)-1]
	}
	// An empty update must not clear another account's cache.
	if next.equal(s.original) || next == nil && s.original != nil && s.original.Binding != binding {
		return false, len(cookies), nil
	}
	_, err := updateLocalData(s.scope.profile, func(d *localData) error {
		if !d.Cookies.equal(s.original) {
			return errors.New("aTrust Cookie 已变更")
		}
		d.Cookies = next
		return nil
	})
	if err != nil {
		return false, 0, err
	}
	s.original = next
	return true, len(cookies), nil
}

func (m *Manager) loadATrustSessionCookies(scope aTrustCookieScope) []auth.StoredCookie {
	m.mu.Lock()
	defer m.mu.Unlock()
	stored := m.aTrustCookies[scope]
	if len(stored) == 0 {
		return nil
	}
	return slices.Clone(stored)
}

func (m *Manager) saveATrustSessionCookies(scope aTrustCookieScope, cookies []auth.StoredCookie) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	prev := m.aTrustCookies[scope]
	if slices.Equal(prev, cookies) {
		return false
	}
	if len(cookies) == 0 {
		delete(m.aTrustCookies, scope)
		return len(prev) > 0
	}
	if m.aTrustCookies == nil {
		m.aTrustCookies = make(map[aTrustCookieScope][]auth.StoredCookie)
	}
	m.aTrustCookies[scope] = slices.Clone(cookies)
	return true
}
