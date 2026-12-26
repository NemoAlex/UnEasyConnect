package topsec

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"
	"uneasyconnect/internal/easyconnect"
)

func TestLogoutUsesNativeStatusHeader(t *testing.T) {
	calls := 0
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		cookie, err := r.Cookie("topafasfasfassession_id")
		if err != nil || cookie.Value != "private-session" || r.URL.Path != "/vone/login/logout" || r.Method != "POST" {
			t.Error("invalid logout request")
		}
		w.Header().Set("X-sv-ret", "0")
		w.Write([]byte("logged out"))
	}))
	defer s.Close()
	c, err := New(easyconnect.Options{Server: s.URL, Dialer: &net.Dialer{}, Timeout: time.Second, Insecure: true})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.authEndpoint, _ = url.Parse(s.URL)
	c.authHTTP = c.http
	c.session = "private-session"
	c.loginInfo = []byte("private config")
	if err = c.Logout(context.Background()); err != nil {
		t.Fatal(err)
	}
	if c.session != "" || c.loginInfo != nil {
		t.Fatal("session retained after logout")
	}
	if err = c.Logout(context.Background()); err != nil || calls != 1 {
		t.Fatal("logout retried after success")
	}
}

func TestLogoutAfterIncompleteSessionConfig(t *testing.T) {
	var logouts atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie(sessionCookie)
		if err != nil || cookie.Value != "confirmed-session" {
			t.Error("missing login session")
		}
		switch r.URL.Path {
		case "/vone/login/get_config_info":
			w.WriteHeader(http.StatusServiceUnavailable)
		case "/vone/login/logout":
			logouts.Add(1)
			w.Header().Set("X-sv-ret", "0")
		default:
			t.Error("unexpected endpoint", r.URL.Path)
		}
	}))
	defer server.Close()
	c, err := New(easyconnect.Options{Server: server.URL, Dialer: &net.Dialer{}, Timeout: time.Second, Insecure: true})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.authEndpoint, _ = url.Parse(server.URL)
	c.authHTTP = c.http
	if err := c.loadSessionConfig(t.Context(), "confirmed-session"); err == nil || c.session != "" || c.loginInfo != nil {
		t.Fatal("incomplete session exposed")
	}
	for range 2 {
		if err := c.Logout(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if logouts.Load() != 1 || c.pendingSession != "" {
		t.Fatal("failed session not released exactly once")
	}
}
