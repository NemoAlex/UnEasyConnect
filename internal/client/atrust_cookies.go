package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/url"
	"os"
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

// ATrustCookieStoreSuffix names the encrypted, per-profile cookie cache.
const ATrustCookieStoreSuffix = ".atrust-cookies"

const (
	aTrustCookieMagic       = "UEC-COOKIE2"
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
	owned    bool
	original []byte // encrypted snapshot, also used to detect concurrent edits
	lastHash [sha256.Size]byte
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
	// Bind the encrypted file and process cache to exactly the same identity.
	// An empty domain here means a selected default domain, never a wildcard.
	data, _ := json.Marshal([]string{aTrustCookieMagic, abs, gateway, device, user, domain, method})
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

// A different account, domain or missing local key is a cache miss. Never
// delete another identity's encrypted file when this scope has nothing to save.
func (s *aTrustCookieStore) loadDisk(now time.Time) ([]auth.StoredCookie, error) {
	profileWriteMu.Lock()
	data, err := readATrustCookieFile(s.scope.profile + ATrustCookieStoreSuffix)
	profileWriteMu.Unlock()
	s.checked, s.owned, s.original = err == nil, false, data
	if err != nil || len(data) == 0 {
		return nil, err
	}
	plain, err := unprotectATrustCookies(data[len(aTrustCookieMagic):], s.scope.binding[:])
	if err != nil {
		return nil, nil
	}
	defer clear(plain)
	var cookies []auth.StoredCookie
	if err := json.Unmarshal(plain, &cookies); err != nil {
		return nil, err
	}
	s.owned, s.lastHash = true, sha256.Sum256(plain)
	out := cookies[:0]
	for _, c := range cookies {
		if auth.IsSessionAuthCookie(c.Name) || !c.Persistent || !c.Expires.After(now) {
			continue
		}
		c.Expires = c.Expires.UTC()
		out = append(out, c)
	}
	return out, nil
}

func (s *aTrustCookieStore) saveDisk(cookies []auth.StoredCookie, now time.Time) (bool, int, error) {
	if !s.checked {
		if _, err := s.loadDisk(now); err != nil {
			return false, 0, err
		}
	}
	// Bound the final file, including authentication metadata. Retain a
	// deterministic prefix of the already sorted cookies when space is tight.
	var data []byte
	var hash [sha256.Size]byte
	for len(cookies) > 0 {
		plain, err := json.Marshal(cookies)
		if err != nil {
			return false, 0, err
		}
		if len(plain) <= maxATrustCookieFileSize {
			hash = sha256.Sum256(plain)
			if s.owned && hash == s.lastHash {
				clear(plain)
				return false, len(cookies), nil
			}
			sealed, err := protectATrustCookies(plain, s.scope.binding[:])
			clear(plain)
			if err != nil {
				return false, 0, err
			}
			if len(aTrustCookieMagic)+len(sealed) <= maxATrustCookieFileSize {
				data = append([]byte(aTrustCookieMagic), sealed...)
				break
			}
		} else {
			clear(plain)
		}
		cookies = cookies[:len(cookies)-1]
	}
	if len(data) == 0 && !s.owned {
		return false, 0, nil
	}
	profileWriteMu.Lock()
	defer profileWriteMu.Unlock()
	path := s.scope.profile + ATrustCookieStoreSuffix
	current, err := readATrustCookieFile(path)
	if err != nil {
		return false, 0, err
	}
	if !bytes.Equal(current, s.original) {
		return false, 0, errors.New("aTrust Cookie 文件已变更")
	}
	if len(data) == 0 {
		err = os.Remove(path)
	} else {
		err = writeATrustCookieFile(s.scope.profile, path, data)
	}
	if err != nil {
		return false, 0, err
	}
	s.owned, s.original, s.lastHash = len(data) > 0, data, hash
	return true, len(cookies), nil
}

// Called under profileWriteMu. Discard oversized files and the old plaintext
// format, which cannot establish which account and domain issued the cookies.
func readATrustCookieFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("aTrust Cookie 文件必须是普通文件")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	if opened, err := f.Stat(); err != nil || !os.SameFile(info, opened) {
		f.Close()
		return nil, errors.New("aTrust Cookie 文件已变更")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxATrustCookieFileSize+1))
	f.Close()
	if err != nil {
		return nil, err
	}
	if len(data) > maxATrustCookieFileSize {
		return nil, os.Remove(path)
	}
	if !bytes.HasPrefix(data, []byte(aTrustCookieMagic)) {
		var legacy struct{ Version int }
		if json.Unmarshal(data, &legacy) == nil && legacy.Version == 1 {
			return nil, os.Remove(path)
		}
		return nil, errors.New("无法识别 aTrust Cookie 文件格式")
	}
	return data, nil
}

func writeATrustCookieFile(profile, path string, data []byte) error {
	if len(data) > maxATrustCookieFileSize {
		return errors.New("aTrust Cookie 文件超出大小限制")
	}
	info, err := os.Stat(profile)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".uneasyconnect-cookies-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(data); err == nil {
		err = preserveProfileOwner(tmp, info)
	}
	if err == nil {
		err = tmp.Sync()
	}
	closeErr := tmp.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(tmp.Name(), path)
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

// ClearATrustCookies drops in-memory non-session-auth cookies associated with a
// deleted profile path.
func (m *Manager) ClearATrustCookies(profile string) {
	if profile == "" {
		return
	}
	profile, err := filepath.Abs(profile)
	if err != nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for scope := range m.aTrustCookies {
		if scope.profile == profile {
			delete(m.aTrustCookies, scope)
		}
	}
}
