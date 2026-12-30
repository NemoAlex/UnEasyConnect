package auth

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"image"
	"image/png"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"uneasyconnect/internal/atrustref/client/authchallenge"
)

func TestGatewayCookieJarLifecycle(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	jar := newGatewayCookieJar("vpn.example.com:443")
	jar.now = func() time.Time { return now }

	gatewayURL := &url.URL{Scheme: "https", Host: "vpn.example.com:443", Path: "/passport/v1/auth/psw"}
	otherURL := &url.URL{Scheme: "https", Host: "idp.other.example:443", Path: "/login"}

	// Cookies from a non-gateway origin must never be captured.
	jar.SetCookies(otherURL, []*http.Cookie{
		{Name: "idp_cookie", Value: "secret", Path: "/", MaxAge: 3600},
	})
	if got := jar.Export(false); len(got) != 0 {
		t.Fatalf("captured non-gateway cookies: %+v", got)
	}

	// Gateway sets active session auth cookies, persistent cookies, path-scoped
	// cookies, domain-scoped cookies, and a non-sid session cookie.
	jar.SetCookies(gatewayURL, []*http.Cookie{
		{Name: "sid", Value: "s1", Path: "/", MaxAge: 3600},
		{Name: "sid.sig", Value: "s1sig", Path: "/", MaxAge: 3600},
		{Name: "sid-legacy", Value: "s1l", Path: "/", MaxAge: 3600},
		{Name: "sid-legacy.sig", Value: "s1lsig", Path: "/", MaxAge: 3600},
		{Name: "straceid", Value: "trace-1", Path: "/", MaxAge: 86400, HttpOnly: true, Secure: true},
		{Name: "straceid.sig", Value: "trace-sig-1", Path: "/", Expires: now.Add(24 * time.Hour), HttpOnly: true},
		{Name: "scoped", Value: "auth-only", MaxAge: 3600}, // Default path -> /passport/v1/auth
		{Name: "domain_ck", Value: "d1", Domain: ".example.com", Path: "/", MaxAge: 7200},
		{Name: "bad_psl", Value: "x", Domain: ".com", Path: "/", MaxAge: 3600},
		{Name: "wrong_dom", Value: "x", Domain: "other.example.com", Path: "/", MaxAge: 3600},
		{Name: "ephemeral", Value: "mem-only", Path: "/"},
	})

	persistent := jar.Export(true)
	if len(persistent) != 4 {
		t.Fatalf("persistent cookies = %+v, want 4", persistent)
	}
	byName := make(map[string]StoredCookie, len(persistent))
	for _, c := range persistent {
		if IsSessionAuthCookie(c.Name) {
			t.Fatalf("exported session auth cookie %q", c.Name)
		}
		byName[c.Name] = c
	}
	if byName["straceid"].Path != "/" || !byName["straceid"].HostOnly || !byName["straceid"].Secure || !byName["straceid"].HttpOnly {
		t.Fatalf("unexpected straceid metadata: %+v", byName["straceid"])
	}
	if byName["scoped"].Path != "/passport/v1/auth" {
		t.Fatalf("default path = %q, want /passport/v1/auth", byName["scoped"].Path)
	}
	if byName["domain_ck"].Domain != "example.com" || byName["domain_ck"].HostOnly {
		t.Fatalf("unexpected domain_ck: %+v", byName["domain_ck"])
	}

	all := jar.Export(false)
	if len(all) != 5 {
		t.Fatalf("all non-sid cookies = %+v, want 5", all)
	}

	// Reload into a fresh jar (simulating restart with tampered sid and expired entries).
	jar2 := newGatewayCookieJar("vpn.example.com:443")
	jar2.now = func() time.Time { return now }
	toLoad := append([]StoredCookie{
		{Name: "sid", Value: "injected", Domain: "vpn.example.com", HostOnly: true, Path: "/", Persistent: true, Expires: now.Add(time.Hour)},
		{Name: "expired_ck", Value: "old", Domain: "vpn.example.com", HostOnly: true, Path: "/", Persistent: true, Expires: now.Add(-time.Minute)},
		{Name: "foreign", Value: "no", Domain: "other.example.com", HostOnly: true, Path: "/", Persistent: true, Expires: now.Add(time.Hour)},
	}, all...)
	jar2.Load(toLoad)
	for _, host := range []string{"vpn.example.com:8443", "sibling.example.com:443"} {
		if got := jar2.Cookies(&url.URL{Scheme: "https", Host: host, Path: "/"}); len(got) != 0 {
			t.Errorf("restored cookies sent outside gateway to %s", host)
		}
	}

	// Root URL should get straceid, straceid.sig, domain_ck, ephemeral, NOT sid or /passport/v1/auth scoped.
	rootCookies := jar2.Cookies(&url.URL{Scheme: "https", Host: "vpn.example.com:443", Path: "/passport/v1/public/authConfig"})
	rootNames := make(map[string]string)
	for _, c := range rootCookies {
		rootNames[c.Name] = c.Value
	}
	if rootNames["sid"] != "" || rootNames["scoped"] != "" {
		t.Fatalf("unexpected root cookies: %+v", rootNames)
	}
	if rootNames["straceid"] != "trace-1" || rootNames["straceid.sig"] != "trace-sig-1" || rootNames["domain_ck"] != "d1" || rootNames["ephemeral"] != "mem-only" {
		t.Fatalf("missing restored cookies on authConfig: %+v", rootNames)
	}

	// /passport/v1/auth/psw MUST also receive the path-scoped cookie.
	authCookies := jar2.Cookies(gatewayURL)
	foundScoped := false
	for _, c := range authCookies {
		if c.Name == "scoped" && c.Value == "auth-only" {
			foundScoped = true
		}
	}
	if !foundScoped {
		t.Fatalf("path-scoped cookie not restored for %s: %+v", gatewayURL, authCookies)
	}

	// Loaded cookies that the server does NOT re-send still export for login #3.
	if exported := jar2.Export(true); len(exported) != 4 {
		t.Fatalf("re-exported persistent cookies = %+v, want 4", exported)
	}

	// Server deletion removes previously loaded cookie.
	jar2.SetCookies(gatewayURL, []*http.Cookie{
		{Name: "straceid", Path: "/", MaxAge: -1},
		{Name: "straceid.sig", Path: "/", Expires: time.Unix(1, 0)},
	})
	if remaining := jar2.Export(true); len(remaining) != 2 {
		t.Fatalf("remaining after delete = %+v, want 2", remaining)
	}
}

func TestSecondLoginSkipsClickCaptchaWithPreservedCookies(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	mod, exp := key.N.Text(16), strconv.Itoa(key.E)

	var captchaPrompts, authPswCalls, authConfigWithTrace atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/passport/v1/public/authConfig":
			if tc, err := r.Cookie("straceid"); err == nil && tc.Value == "verified-trace" {
				if sig, err := r.Cookie("straceid.sig"); err == nil && sig.Value == "verified-sig" {
					authConfigWithTrace.Add(1)
				}
			}
			if _, err := r.Cookie("sid"); err == nil && r.URL.Query().Get("needTicket") == "1" {
				// First authConfig of login #2 must never replay cleared sid.
				if authPswCalls.Load() >= 2 {
					t.Error("cleared sid leaked into second login authConfig")
				}
			}
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: fmt.Sprintf("sid-%d", authPswCalls.Load()+1), Path: "/"})
			http.SetCookie(w, &http.Cookie{Name: "sid.sig", Value: "sid-sig", Path: "/"})
			fmt.Fprintf(w, `{"code":0,"data":{"isLogin":0,"csrfToken":"csrf","pubKey":"%s","pubKeyExp":"%s","antiReplayRand":"rand","authServerInfoList":[{"authType":"auth/psw","loginDomain":"local"}]}}`, mod, exp)
		case "/passport/v1/public/checkCode":
			_ = png.Encode(w, image.NewGray(image.Rect(0, 0, 272, 192)))
		case "/passport/v1/auth/psw":
			authPswCalls.Add(1)
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Error(err)
				http.Error(w, "", 500)
				return
			}
			hasVerifiedTrace := false
			if tc, err := r.Cookie("straceid"); err == nil && tc.Value == "verified-trace" {
				if sig, err := r.Cookie("straceid.sig"); err == nil && sig.Value == "verified-sig" {
					hasVerifiedTrace = true
				}
			}
			if !hasVerifiedTrace && body["graphCheckCode"] == nil {
				fmt.Fprint(w, `{"code":75500000,"data":{"graphCheckCodeEnable":1,"antiReplayRand":"rand2"}}`)
				return
			}
			// Simulate official gateway issuing long-lived straceid cookies upon verified login.
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "active-sid", Path: "/", HttpOnly: true})
			http.SetCookie(w, &http.Cookie{Name: "sid.sig", Value: "active-sig", Path: "/", HttpOnly: true})
			http.SetCookie(w, &http.Cookie{Name: "straceid", Value: "verified-trace", Path: "/", MaxAge: 86400, HttpOnly: true})
			http.SetCookie(w, &http.Cookie{Name: "straceid.sig", Value: "verified-sig", Path: "/", MaxAge: 86400, HttpOnly: true})
			fmt.Fprint(w, `{"code":0}`)
		case "/passport/v1/user/onlineInfo":
			fmt.Fprint(w, `{"code":0,"data":{"username":"alice"}}`)
		case "/passport/v1/user/logout":
			http.SetCookie(w, &http.Cookie{Name: "sid", Path: "/", MaxAge: -1})
			http.SetCookie(w, &http.Cookie{Name: "sid.sig", Path: "/", MaxAge: -1})
			fmt.Fprint(w, `{"code":0}`)
		default:
			t.Errorf("unexpected route %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	newSess := func() *Session {
		s := NewSessionContext(t.Context(), srv.Listener.Addr().String(), nil)
		s.ConfigureTLS(srv.Client().Transport.(*http.Transport).TLSClientConfig, nil)
		return s
	}
	handler := authchallenge.HandlerFuncs{
		ClickCaptcha: func(authchallenge.ClickCaptchaChallenge) (authchallenge.ClickCaptchaResponse, error) {
			captchaPrompts.Add(1)
			return authchallenge.ClickCaptchaResponse{Width: 272, Height: 192, Points: []authchallenge.Point{{X: 10, Y: 20}}}, nil
		},
	}

	// Login #1: requires click captcha, then logs out.
	s1 := newSess()
	defer s1.Close()
	if _, err := s1.Login(PasswordLogin{Username: "alice", Password: "secret", Domain: "local"}, LoginOptions{
		DeviceID:         "00112233445566778899aabbccddeeff",
		ChallengeHandler: handler,
	}); err != nil {
		t.Fatalf("first login failed: %v", err)
	}
	if err := s1.Logout(t.Context()); err != nil {
		t.Fatalf("logout failed: %v", err)
	}
	saved := s1.StoredCookies(true)
	if len(saved) != 2 {
		t.Fatalf("saved persistent cookies = %+v, want 2 (straceid + straceid.sig)", saved)
	}
	if captchaPrompts.Load() != 1 {
		t.Fatalf("first login captcha prompts = %d, want 1", captchaPrompts.Load())
	}

	// Login #2: loads preserved persistent cookies before first request, skips click captcha.
	s2 := newSess()
	defer s2.Close()
	s2.SetStoredCookies(saved)
	if _, err := s2.Login(PasswordLogin{Username: "alice", Password: "secret", Domain: "local"}, LoginOptions{
		DeviceID:         "00112233445566778899aabbccddeeff",
		ChallengeHandler: handler,
	}); err != nil {
		t.Fatalf("second login failed: %v", err)
	}
	if captchaPrompts.Load() != 1 {
		t.Fatalf("second login unexpectedly prompted captcha (total=%d)", captchaPrompts.Load())
	}
	if authConfigWithTrace.Load() == 0 {
		t.Fatal("second login authConfig did not send preserved straceid cookies")
	}
}

func TestGatewayCookieJarRejectsInvalidScope(t *testing.T) {
	u := &url.URL{Scheme: "https", Host: "vpn.example.com:443", Path: "/login"}
	for _, domain := range []string{".", "..example.com", "example.com.", " .example.com", ".com", "example.org"} {
		jar := newGatewayCookieJar(u.Host)
		jar.SetCookies(u, []*http.Cookie{{Name: "theme", Value: "blue", Domain: domain, Path: "/"}})
		if len(jar.Cookies(u)) != 0 || len(jar.Export(false)) != 0 {
			t.Errorf("invalid domain %q accepted", domain)
		}
	}
	for _, path := range []string{"", "invalid", "/x\n", "/" + strings.Repeat("x", maxCookiePathLen)} {
		jar := newGatewayCookieJar(u.Host)
		jar.Load([]StoredCookie{{Name: "theme", Value: "blue", Domain: u.Hostname(), HostOnly: true, Path: path}})
		if len(jar.Cookies(u)) != 0 || len(jar.Export(false)) != 0 {
			t.Errorf("invalid path widened to root (length %d)", len(path))
		}
	}
}

func TestGatewayCookieJarRejectsStaleReplacements(t *testing.T) {
	u := &url.URL{Scheme: "https", Host: "vpn.example.com:443", Path: "/"}
	old := StoredCookie{Name: "theme", Value: "blue", Domain: u.Hostname(), HostOnly: true, Path: "/"}
	for _, tc := range []struct {
		name string
		c    *http.Cookie
	}{
		{"oversized", &http.Cookie{Name: "theme", Path: "/", Value: strings.Repeat("a", maxCookieValueLen+1)}},
		{"partitioned", &http.Cookie{Name: "theme", Path: "/", Value: "other", Partitioned: true, Secure: true}},
		{"removed", &http.Cookie{Name: "theme", Path: "/", MaxAge: -1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			jar := newGatewayCookieJar(u.Host)
			jar.Load([]StoredCookie{old})
			jar.SetCookies(u, []*http.Cookie{tc.c})
			if len(jar.Export(false)) != 0 || len(jar.unrevoked([]StoredCookie{old})) != 0 {
				t.Fatal("obsolete cookie retained")
			}
		})
	}
	jar := newGatewayCookieJar(u.Host)
	jar.SetCookies(u, []*http.Cookie{{Name: "theme", Path: "/", MaxAge: -1}})
	jar.Load([]StoredCookie{old})
	if len(jar.Cookies(u)) != 0 {
		t.Fatal("restored cookie deleted during discovery")
	}
	jar.SetCookies(u, []*http.Cookie{{Name: "theme", Path: "/", Value: "fresh"}})
	jar.Load([]StoredCookie{old})
	if got := jar.Cookies(u); len(got) != 1 || got[0].Value != "fresh" {
		t.Fatal("overwrote a more recent cookie")
	}
}
