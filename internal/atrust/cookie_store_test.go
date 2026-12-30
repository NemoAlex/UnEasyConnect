package atrust

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"uneasyconnect/internal/atrustref/client/atrust/auth"
	"uneasyconnect/internal/protocol"
)

type memoryCookieStore struct {
	mu        sync.Mutex
	cookies   []auth.StoredCookie
	loadCalls int
	saveCalls int
}

func (m *memoryCookieStore) Load(context.Context) []auth.StoredCookie {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.loadCalls++
	return slices.Clone(m.cookies)
}

func (m *memoryCookieStore) Save(_ context.Context, cookies []auth.StoredCookie) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.saveCalls++
	m.cookies = slices.Clone(cookies)
}

func TestClientCookieStoreScopedLifecycle(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var authConfigCalls, discoverySawCookie, pswSawCookie, keepAliveRotated atomic.Int32
	var rejectNext, revokeNext atomic.Bool

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/passport/v1/public/authConfig":
			call := authConfigCalls.Add(1)
			if c, err := r.Cookie("straceid"); err == nil && c.Value == "trace-v1" && call == 1 {
				discoverySawCookie.Add(1)
			}
			if r.URL.Query().Get("needTicket") == "0" {
				// KeepAlive refresh rotates persistent cookie.
				keepAliveRotated.Add(1)
				http.SetCookie(w, &http.Cookie{Name: "straceid", Value: "trace-v2", Path: "/", MaxAge: 3600})
				fmt.Fprint(w, `{"code":0,"data":{"isLogin":1,"csrfToken":"csrf"}}`)
				return
			}
			fmt.Fprintf(w, `{"code":0,"data":{"isLogin":0,"csrfToken":"csrf","pubKey":"%x","pubKeyExp":"65537","antiReplayRand":"rnd","authServerInfoList":[{"authType":"auth/psw","loginDomain":"local"}]}}`, key.N)
		case "/passport/v1/auth/psw":
			if revokeNext.Load() {
				http.SetCookie(w, &http.Cookie{Name: "sess_hint", Path: "/", MaxAge: -1})
				http.SetCookie(w, &http.Cookie{Name: "sess_hint", Value: "new", Path: "/"})
				http.SetCookie(w, &http.Cookie{Name: "straceid", Value: "rotation", Path: "/", MaxAge: 3600})
				http.SetCookie(w, &http.Cookie{Name: "unexpected", Value: "new", Path: "/"})
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if rejectNext.Load() {
				http.SetCookie(w, &http.Cookie{Name: "straceid", Value: "failed-login-value", Path: "/", MaxAge: 3600})
				fmt.Fprint(w, `{"code":75500001,"message":"bad password"}`)
				return
			}
			if c, err := r.Cookie("straceid"); err == nil && c.Value == "trace-v1" {
				pswSawCookie.Add(1)
			}
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "live-sid", Path: "/"})
			http.SetCookie(w, &http.Cookie{Name: "straceid", Value: "trace-v1", Path: "/", MaxAge: 3600})
			http.SetCookie(w, &http.Cookie{Name: "sess_hint", Value: "mem-1", Path: "/"})
			fmt.Fprint(w, `{"code":0}`)
		case "/passport/v1/user/onlineInfo":
			fmt.Fprint(w, `{"code":0,"data":{"username":"alice"}}`)
		case "/passport/v1/user/logout":
			http.SetCookie(w, &http.Cookie{Name: "sid", Path: "/", MaxAge: -1})
			fmt.Fprint(w, `{"code":0}`)
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	const deviceID = "00112233445566778899aabbccddeeff"
	store := &memoryCookieStore{
		cookies: []auth.StoredCookie{{
			Name:       "straceid",
			Value:      "trace-v1",
			Domain:     "127.0.0.1",
			HostOnly:   true,
			Path:       "/",
			Persistent: true,
			Expires:    time.Now().Add(time.Hour).UTC(),
		}},
	}
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	newClient := func() *Client {
		opts := protocol.Options{
			Server:  srv.URL,
			Dialer:  &net.Dialer{},
			Timeout: 5 * time.Second,
			RootCAs: roots,
		}
		c, err := New(opts, "", deviceID) // empty domain triggers GetAuthInfoList discovery
		if err != nil {
			t.Fatal(err)
		}
		c.SetCookieStoreFactory(func(user, domain, method string) CookieStore {
			if user != "alice" || domain != "local" || method != "auth/psw" {
				t.Fatal("incorrect cookie scope")
			}
			return store
		})
		return c
	}

	// Probe must NOT load or overwrite stored cookies.
	probeClient := newClient()
	if _, err := probeClient.Probe(t.Context()); err != nil {
		t.Fatalf("Probe failed: %v", err)
	}
	if store.loadCalls != 0 || store.saveCalls != 0 {
		t.Fatalf("Probe touched cookie store: load=%d save=%d", store.loadCalls, store.saveCalls)
	}
	authConfigCalls.Store(0)

	// Discovery is unscoped. Only load the store for the selected domain.
	c := newClient()
	if err := c.Login(t.Context(), "alice", "secret"); err != nil {
		t.Fatalf("Login failed: %v", err)
	}
	if discoverySawCookie.Load() != 0 || pswSawCookie.Load() != 1 {
		t.Fatalf("unexpected cookie scope: discovery=%d psw=%d", discoverySawCookie.Load(), pswSawCookie.Load())
	}
	if err := c.KeepAlive(t.Context()); err != nil {
		t.Fatalf("KeepAlive failed: %v", err)
	}
	c.Close()

	var foundTrace, foundSession bool
	for _, ck := range store.cookies {
		if auth.IsSessionAuthCookie(ck.Name) {
			t.Fatalf("session auth cookie leaked to store: %+v", ck)
		}
		if ck.Name == "straceid" && ck.Value == "trace-v2" && ck.Persistent {
			foundTrace = true
		}
		if ck.Name == "sess_hint" && ck.Value == "mem-1" && !ck.Persistent {
			foundSession = true
		}
	}
	if !foundTrace || !foundSession {
		t.Fatalf("unexpected saved cookies after KeepAlive+Close: %+v", store.cookies)
	}

	// A failed login must not overwrite previously saved cookies.
	savesBefore := store.saveCalls
	rejectNext.Store(true)
	c2 := newClient()
	if err := c2.Login(t.Context(), "alice", "wrong"); err == nil {
		t.Fatal("expected failed login")
	}
	c2.Close()
	if store.saveCalls != savesBefore {
		t.Fatalf("failed login saved cookies: before=%d after=%d", savesBefore, store.saveCalls)
	}

	revokeNext.Store(true)
	c3 := newClient()
	if err := c3.Login(t.Context(), "alice", "wrong"); err == nil {
		t.Fatal("expected rejection")
	}
	c3.Close()
	if store.saveCalls != savesBefore+1 || len(store.cookies) != 1 || store.cookies[0].Name != "straceid" || store.cookies[0].Value != "trace-v2" {
		t.Fatal("failed login should only commit explicit revocations")
	}
}

func TestCookieStoreRequiresVerifiedAccount(t *testing.T) {
	for _, tc := range []struct {
		name, method, user string
		insecure           bool
	}{
		{"unverified", "password", "alice", true},
		{"anonymous", "password", "", false},
		{"certificate", "cert", "alice", false},
		{"browser", "cas", "alice", false},
		{"handoff", "portal", "alice", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := New(protocol.Options{Server: "https://vpn.example.test", Dialer: &net.Dialer{}, Timeout: time.Second, Insecure: tc.insecure}, "local", "00112233445566778899aabbccddeeff")
			if err != nil {
				t.Fatal(err)
			}
			c.SetLoginMethod(tc.method)
			c.SetCookieStoreFactory(func(string, string, string) CookieStore {
				t.Fatal("opened cache for unverified or unknown identity")
				return nil
			})
			c.loadCookies(t.Context(), tc.user, "local")
			c.Close()
		})
	}
}

func TestCookieStoreRefusesAnotherAccountsSession(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/passport/v1/public/authConfig":
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "temporary", Path: "/"})
			fmt.Fprint(w, `{"code":0,"data":{"isLogin":1,"csrfToken":"csrf"}}`)
		case "/passport/v1/user/onlineInfo":
			fmt.Fprint(w, `{"code":0,"data":{"username":"bob"}}`)
		default:
			t.Errorf("unexpected request to another account: %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	c, err := New(protocol.Options{Server: srv.URL, Dialer: &net.Dialer{}, Timeout: 5 * time.Second, RootCAs: roots}, "local", "00112233445566778899aabbccddeeff")
	if err != nil {
		t.Fatal(err)
	}
	store := &memoryCookieStore{}
	c.SetCookieStoreFactory(func(string, string, string) CookieStore { return store })
	err = c.Login(t.Context(), "alice", "")
	c.Close()
	if err == nil || store.saveCalls != 0 || c.LoginUsername() != "" {
		t.Fatal("accepted or cached a different account's session")
	}
}
