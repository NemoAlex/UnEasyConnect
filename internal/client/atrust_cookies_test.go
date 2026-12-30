package client

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"image"
	"image/png"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"uneasyconnect/internal/atrustref/client/atrust/auth"
	diag "uneasyconnect/internal/diagnostic"
	"uneasyconnect/internal/easyconnect"
	"uneasyconnect/internal/protocol"
)

func isolateCookieKeys(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("XDG_CACHE_HOME", dir)
}

func TestATrustCookieStoreDiskScopeAndMemory(t *testing.T) {
	isolateCookieKeys(t)
	dir := t.TempDir()
	profile := filepath.Join(dir, "office.yaml")
	if err := os.WriteFile(profile, []byte("vpn:\n  protocol: atrust\n"), 0600); err != nil {
		t.Fatal(err)
	}
	const (
		serverA = "https://vpn-a.example.com"
		serverB = "https://vpn-b.example.com"
		devA    = "00112233445566778899aabbccddeeff"
		devB    = "ffeeddccbbaa99887766554433221100"
	)
	now := time.Now().UTC().Truncate(time.Second)
	var m Manager
	store := openATrustCookieStore(&m, profile, serverA, devA, "alice", "local", "auth/psw").(*aTrustCookieStore)
	store.now = func() time.Time { return now }

	// Saving zero persistent cookies must not create an empty file.
	store.Save(t.Context(), []auth.StoredCookie{
		{Name: "sid", Value: "secret-sid", Domain: "vpn-a.example.com", HostOnly: true, Path: "/", Persistent: true, Expires: now.Add(time.Hour)},
		{Name: "mem_only", Value: "v1", Domain: "vpn-a.example.com", HostOnly: true, Path: "/", Persistent: false},
	})
	cookiePath := profile + ATrustCookieStoreSuffix
	if _, err := os.Stat(cookiePath); !os.IsNotExist(err) {
		t.Fatalf("expected no disk file for session-only cookies, err=%v", err)
	}
	// In-memory session cookie is loaded by the same Manager, NOT a fresh Manager.
	loadedSame := openATrustCookieStore(&m, profile, serverA, devA, "alice", "local", "auth/psw").Load(t.Context())
	if len(loadedSame) != 1 || loadedSame[0].Name != "mem_only" {
		t.Fatalf("same-manager load = %+v, want mem_only", loadedSame)
	}
	var freshMgr Manager
	if loadedFresh := openATrustCookieStore(&freshMgr, profile, serverA, devA, "alice", "local", "auth/psw").Load(t.Context()); len(loadedFresh) != 0 {
		t.Fatalf("fresh-manager load = %+v, want empty", loadedFresh)
	}

	// Only encrypted persistent data should be written.
	var logs strings.Builder
	ctx := diag.Start(diag.WithSink(t.Context(), func(line string) { logs.WriteString(line + "\n") }), "atrust")
	store.Save(ctx, []auth.StoredCookie{
		{Name: "sid", Value: "never-save", Domain: "vpn-a.example.com", HostOnly: true, Path: "/", Persistent: true, Expires: now.Add(time.Hour)},
		{Name: "straceid", Value: "private-trace-value", Domain: "vpn-a.example.com", HostOnly: true, Path: "/", Persistent: true, Expires: now.Add(24 * time.Hour), HttpOnly: true},
		{Name: "mem_only", Value: "private-mem-value", Domain: "vpn-a.example.com", HostOnly: true, Path: "/"},
	})
	info, err := os.Lstat(cookiePath)
	if err != nil {
		t.Fatalf("expected cookie sidecar: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		t.Fatalf("cookie file mode = %o, want 0600", info.Mode().Perm())
	}
	raw, err := os.ReadFile(cookiePath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "never-save") || strings.Contains(string(raw), "private-mem-value") {
		t.Fatalf("sidecar leaked sid or session cookie: %s", raw)
	}
	for _, secret := range []string{"private-trace-value", "straceid", "vpn-a.example.com", devA, "alice"} {
		if strings.Contains(string(raw), secret) {
			t.Fatal("sidecar contains plaintext")
		}
	}
	for _, changed := range [][3]string{{"bob", "local", "auth/psw"}, {"alice", "other", "auth/psw"}, {"alice", "", "auth/psw"}, {"alice", "local", "auth/smsCheckCode"}} {
		other := openATrustCookieStore(&m, profile, serverA, devA, changed[0], changed[1], changed[2])
		if len(other.Load(t.Context())) != 0 {
			t.Fatal("cache shared across identities")
		}
		other.Save(t.Context(), nil)
	}
	if strings.Contains(logs.String(), "private") || strings.Contains(logs.String(), "straceid") || strings.Contains(logs.String(), "vpn-a") {
		t.Fatalf("diagnostics exposed private cookie data: %s", logs.String())
	}

	// Fresh Manager loads persistent cookie for matching (gateway, device), NOT other gateway or device.
	if got := openATrustCookieStore(&freshMgr, profile, serverA, devA, "alice", "local", "auth/psw").Load(t.Context()); len(got) != 1 || got[0].Name != "straceid" {
		t.Fatalf("fresh-manager persistent load = %+v", got)
	}
	if got := openATrustCookieStore(&freshMgr, profile, serverB, devA, "alice", "local", "auth/psw").Load(t.Context()); len(got) != 0 {
		t.Fatalf("wrong gateway loaded cookies: %+v", got)
	}
	if got := openATrustCookieStore(&freshMgr, profile, serverA, devB, "alice", "local", "auth/psw").Load(t.Context()); len(got) != 0 {
		t.Fatalf("wrong device loaded cookies: %+v", got)
	}

	// Deleting all persistent cookies removes the sidecar cleanly.
	store.Save(t.Context(), nil)
	if _, err := os.Stat(cookiePath); !os.IsNotExist(err) {
		t.Fatalf("expected empty cookie sidecar removal, err=%v", err)
	}

	// ClearATrustCookies purges in-memory cookies for a deleted profile.
	store.Save(t.Context(), []auth.StoredCookie{
		{Name: "mem_only", Value: "v2", Domain: "vpn-a.example.com", HostOnly: true, Path: "/"},
	})
	m.ClearATrustCookies(profile)
	if got := openATrustCookieStore(&m, profile, serverA, devA, "alice", "local", "auth/psw").Load(t.Context()); len(got) != 0 {
		t.Fatalf("ClearATrustCookies left memory cookies: %+v", got)
	}
}

func TestATrustCookieStoreAcrossManagers(t *testing.T) {
	isolateCookieKeys(t)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var prompts, pswCalls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/passport/v1/public/authConfig":
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: fmt.Sprintf("sid-%d", pswCalls.Load()+1), Path: "/"})
			fmt.Fprintf(w, `{"code":0,"data":{"isLogin":0,"csrfToken":"csrf","pubKey":"%x","pubKeyExp":"65537","antiReplayRand":"rnd","authServerInfoList":[{"authType":"auth/psw","loginDomain":"local"}]}}`, key.N)
		case "/passport/v1/public/checkCode":
			_ = png.Encode(w, image.NewGray(image.Rect(0, 0, 272, 192)))
		case "/passport/v1/auth/psw":
			pswCalls.Add(1)
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Error(err)
				http.Error(w, "", 500)
				return
			}
			hasTrace := false
			if tc, err := r.Cookie("straceid"); err == nil && tc.Value == "trusted-trace" {
				if sig, err := r.Cookie("straceid.sig"); err == nil && sig.Value == "trusted-sig" {
					hasTrace = true
				}
			}
			if !hasTrace && body["graphCheckCode"] == nil {
				fmt.Fprint(w, `{"code":75500000,"data":{"graphCheckCodeEnable":1,"antiReplayRand":"rnd2"}}`)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "online-sid", Path: "/"})
			http.SetCookie(w, &http.Cookie{Name: "straceid", Value: "trusted-trace", Path: "/", MaxAge: 86400, HttpOnly: true})
			http.SetCookie(w, &http.Cookie{Name: "straceid.sig", Value: "trusted-sig", Path: "/", MaxAge: 86400, HttpOnly: true})
			fmt.Fprint(w, `{"code":0}`)
		case "/passport/v1/user/onlineInfo":
			fmt.Fprint(w, `{"code":0,"data":{"username":"demo"}}`)
		case "/passport/v1/user/logout":
			http.SetCookie(w, &http.Cookie{Name: "sid", Path: "/", MaxAge: -1})
			fmt.Fprint(w, `{"code":0}`)
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	path := writeConfig(t, fmt.Sprintf("vpn: {protocol: atrust, server: '%s', username: demo, password: secret, atrust: {auth_domain: local}}\nconnection: {tls: {fingerprint: '%x'}}\nnetwork: {mode: socks}\n", srv.URL, sha256.Sum256(srv.Certificate().Raw)))
	runOnce := func() error {
		cfg, err := loadCommandConfig(path, "login", "", false)
		if err != nil {
			return err
		}
		m := Manager{ChallengeUI: challengePromptFunc(func(ch easyconnect.Challenge) (string, error) {
			if ch.Kind != "click-captcha" {
				return "", fmt.Errorf("unexpected challenge %s", ch.Kind)
			}
			prompts.Add(1)
			return "[[10,20],[30,40],[50,60]]", nil
		})}
		cfg.session, err = m.acquire(path)
		if err != nil {
			return err
		}
		defer cfg.session.release()
		return runConfigured(t.Context(), &cfg, path, io.Discard, false, func() {})
	}

	// First login triggers click captcha and persists straceid + straceid.sig.
	if err := runOnce(); err != nil {
		t.Fatalf("first login failed: %v", err)
	}
	if prompts.Load() != 1 {
		t.Fatalf("first login prompts = %d, want 1", prompts.Load())
	}
	if _, err := os.Stat(path + ATrustCookieStoreSuffix); err != nil {
		t.Fatalf("missing persisted cookie sidecar: %v", err)
	}

	// The local fixture checks persistence in a fresh Manager, not real gateway policy.
	if err := runOnce(); err != nil {
		t.Fatalf("second login failed: %v", err)
	}
	if prompts.Load() != 1 {
		t.Fatalf("second login unexpectedly prompted captcha (total=%d)", prompts.Load())
	}
}

func TestATrustCookieStoreBudgetAndCleanup(t *testing.T) {
	isolateCookieKeys(t)
	path := writeConfig(t, "vpn: {}\n")
	file := path + ATrustCookieStoreSuffix
	open := func() *aTrustCookieStore {
		return openATrustCookieStore(nil, path, "https://example.test", "device", "alice", "local", "auth/psw").(*aTrustCookieStore)
	}
	for _, old := range []string{`{"version":1,"cookies":[]}`, strings.Repeat("a", maxATrustCookieFileSize+1)} {
		if err := os.WriteFile(file, []byte(old), 0600); err != nil {
			t.Fatal(err)
		}
		s := open()
		if len(s.Load(t.Context())) != 0 {
			t.Fatal("loaded an unsafe file")
		}
		s.Save(t.Context(), nil)
		if _, err := os.Lstat(file); !os.IsNotExist(err) {
			t.Fatalf("stale file not removed: %v", err)
		}
	}
	var batch []auth.StoredCookie
	for i := range 17 {
		batch = append(batch, auth.StoredCookie{Name: fmt.Sprintf("test%02d", i), Value: strings.Repeat("x", 4000), Domain: "example.test", Path: "/", HostOnly: true, Persistent: true, Expires: time.Now().Add(time.Hour)})
	}
	s := open()
	s.Save(t.Context(), batch)
	raw, err := os.ReadFile(file)
	if err != nil || len(raw) > maxATrustCookieFileSize {
		t.Fatalf("file size %d: %v", len(raw), err)
	}
	next := open()
	got := next.Load(t.Context())
	if len(got) == 0 || len(got) >= len(batch) {
		t.Fatalf("unexpected number of restored entries %d", len(got))
	}
	next.Save(t.Context(), nil)
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatalf("expected cache removal: %v", err)
	}
	raw[len(raw)-1] ^= 1
	if err := os.WriteFile(file, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if len(open().Load(t.Context())) != 0 {
		t.Fatal("tampered cache loaded")
	}
}

func TestATrustCookieStoreNoPlaintextFallback(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows uses DPAPI")
	}
	isolateCookieKeys(t)
	path := writeConfig(t, "vpn: {}\n")
	cache, err := os.UserCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(cache, "UnEasyConnect", "keys")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	s := openATrustCookieStore(nil, path, "https://example.test", "device", "alice", "local", "auth/psw")
	s.Save(t.Context(), []auth.StoredCookie{{Name: "theme", Value: "private", Domain: "example.test", Path: "/", HostOnly: true, Persistent: true, Expires: time.Now().Add(time.Hour)}})
	if _, err := os.Stat(path + ATrustCookieStoreSuffix); !os.IsNotExist(err) {
		t.Fatal("cache written despite unsafe key directory")
	}
}

func TestATrustCookieStoreRejectedLoginScope(t *testing.T) {
	isolateCookieKeys(t)
	var sent atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/passport/v1/public/authConfig" {
			t.Errorf("unexpected request %s", r.URL.Path)
		}
		sent.Store(int32(len(r.Cookies())))
		for _, name := range []string{"theme", "layout"} {
			http.SetCookie(w, &http.Cookie{Name: name, Path: "/", MaxAge: -1})
		}
		http.SetCookie(w, &http.Cookie{Name: "new", Value: "ignore", Path: "/", MaxAge: 300})
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	profile := writeConfig(t, "vpn: {}\n")
	const device = "00112233445566778899aabbccddeeff"
	var m Manager
	s := openATrustCookieStore(&m, profile, srv.URL, device, "alice", "local", "auth/psw")
	s.Save(t.Context(), []auth.StoredCookie{
		{Name: "theme", Value: "blue", Domain: "127.0.0.1", HostOnly: true, Path: "/", Persistent: true, Expires: time.Now().Add(time.Hour)},
		{Name: "layout", Value: "compact", Domain: "127.0.0.1", HostOnly: true, Path: "/"},
	})
	for _, tc := range []struct {
		user, domain string
		insecure     bool
		want         int32
	}{
		{"alice", "local", true, 0},
		{"bob", "local", false, 0},
		{"alice", "other", false, 0},
		{"alice", "local", false, 2},
		{"alice", "local", false, 0},
	} {
		sent.Store(-1)
		cfg := Config{Protocol: "atrust", Server: srv.URL, Mode: "login", Insecure: tc.insecure}
		cfg.ATrustDeviceID, cfg.Username, cfg.ATrustDomain = device, tc.user, tc.domain
		cfg.session = &session{manager: &m}
		opts := protocol.Options{Server: srv.URL, Insecure: tc.insecure, Dialer: &net.Dialer{}, Timeout: 5 * time.Second}
		if !tc.insecure {
			opts.Fingerprints = protocol.Fingerprints{sha256.Sum256(srv.Certificate().Raw): {}}
		}
		c, err := newATrustClient(t.Context(), &cfg, profile, opts, false)
		if err != nil {
			t.Fatal(err)
		}
		err = c.Login(t.Context(), tc.user, "")
		c.Close()
		if err == nil || sent.Load() != tc.want {
			t.Fatalf("expected rejection with %d cookies, got %d; err=%v", tc.want, sent.Load(), err)
		}
	}
	if len(s.Load(t.Context())) != 0 {
		t.Fatal("revoked or new cookies survived failed authentication")
	}
}
