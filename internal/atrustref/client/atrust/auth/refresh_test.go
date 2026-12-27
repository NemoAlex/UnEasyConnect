package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRefreshUsesLatestCookiesAndCSRF(t *testing.T) {
	calls := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Method != "GET" || r.URL.Path != "/passport/v1/public/authConfig" || r.URL.Query().Get("needTicket") != "0" || r.URL.Query().Has("mod") {
			t.Errorf("unexpected refresh request: %s %s", r.Method, r.URL)
		}
		cookie, err := r.Cookie("sid")
		if err != nil || cookie.Value != fmt.Sprintf("sid-%d", calls-1) {
			t.Errorf("cookie = %v, %v", cookie, err)
		}
		if got := r.Header.Get("x-csrf-token"); got != fmt.Sprintf("csrf-%d", calls-1) {
			t.Errorf("csrf = %q", got)
		}
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: fmt.Sprintf("sid-%d", calls), Path: "/"})
		fmt.Fprintf(w, `{"code":0,"data":{"isLogin":1,"security":{"csrfToken":"csrf-%d"}}}`, calls)
	}))
	defer server.Close()
	s := NewSession(strings.TrimPrefix(server.URL, "https://"), nil)
	s.Restore("device", "sid-0", nil)
	s.csrfToken = "csrf-0"
	for i := 1; i <= 2; i++ {
		result, err := s.Refresh(context.Background())
		if err != nil || result.SID != fmt.Sprintf("sid-%d", i) {
			t.Fatalf("refresh %d = %+v, %v", i, result, err)
		}
		if len(result.Cookies) != 1 || result.Cookies[0].Value != result.SID {
			t.Fatalf("persisted cookies = %+v", result.Cookies)
		}
	}
}

func TestRefreshRejectsInvalidResponses(t *testing.T) {
	for _, tt := range []struct {
		name      string
		status    int
		body      string
		deleteSID bool
		invalid   bool
	}{
		{"logged out", 200, `{"code":0,"data":{"isLogin":0}}`, false, true},
		{"invalid SID", 200, `{"code":10000004}`, false, true},
		{"expired session", 200, `{"code":75500002}`, false, true},
		{"unauthorized", 401, `{}`, false, true},
		{"forbidden", 403, `{}`, false, true},
		{"server error", 503, `{"code":0,"data":{"isLogin":1}}`, false, false},
		{"business error", 200, `{"code":123,"data":{"isLogin":1}}`, false, false},
		{"missing code", 200, `{"data":{"isLogin":1}}`, false, false},
		{"missing login state", 200, `{"code":0,"data":{}}`, false, false},
		{"bad JSON", 200, `{`, false, false},
		{"deleted cookie", 200, `{"code":0,"data":{"isLogin":1}}`, true, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tt.deleteSID {
					http.SetCookie(w, &http.Cookie{Name: "sid", Path: "/", MaxAge: -1})
				}
				w.WriteHeader(tt.status)
				fmt.Fprint(w, tt.body)
			}))
			defer server.Close()
			s := NewSession(strings.TrimPrefix(server.URL, "https://"), nil)
			s.Restore("device", "old", nil)
			result, err := s.Refresh(context.Background())
			if err == nil || result.SID != "" || errors.Is(err, ErrSessionInvalid) != tt.invalid {
				t.Fatalf("refresh = %+v, %v", result, err)
			}
		})
	}
}

func TestSnapshotAfterResourceResponseAndRestorePrecedence(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie("sid")
		if err != nil || cookie.Value != "explicit" {
			t.Errorf("cookie = %v, %v", cookie, err)
		}
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "resource-sid", Path: "/"})
		fmt.Fprint(w, `{"code":0,"data":{}}`)
	}))
	defer server.Close()
	host := strings.TrimPrefix(server.URL, "https://")
	s := NewSession(host, nil)
	s.Restore("device", "explicit", []Cookie{{Host: host, Scheme: "https", Name: "sid", Value: "stale"}})
	if _, err := s.ClientResource(); err != nil {
		t.Fatal(err)
	}
	result, err := s.Snapshot()
	if err != nil || result.SID != "resource-sid" {
		t.Fatalf("snapshot = %+v, %v", result, err)
	}
}

func TestRefreshCancellation(t *testing.T) {
	started := make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-r.Context().Done()
	}))
	defer server.Close()
	s := NewSession(strings.TrimPrefix(server.URL, "https://"), nil)
	s.Restore("device", "sid", nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := s.Refresh(ctx); done <- err }()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("request did not arrive")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("refresh did not cancel")
	}
}

func TestLogoutAfterRefresh(t *testing.T) {
	for _, status := range []int{200, 307, 503} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/passport/v1/public/authConfig":
					http.SetCookie(w, &http.Cookie{Name: "sid", Value: "new", Path: "/"})
					fmt.Fprint(w, `{"code":0,"data":{"isLogin":1,"csrfToken":"latest"}}`)
				case "/passport/v1/user/logout":
					cookie, err := r.Cookie("sid")
					if err != nil || cookie.Value != "new" || r.Header.Get("x-csrf-token") != "latest" || r.Method != "POST" {
						t.Error("stale logout context")
					}
					w.Header().Set("Location", "/other")
					w.WriteHeader(status)
					fmt.Fprint(w, `{"code":0}`)
				default:
					t.Error("followed redirect")
				}
			}))
			defer server.Close()
			s := newTLSTestSession(server)
			defer s.Close()
			s.Restore("test", "old", nil)
			if _, err := s.Refresh(t.Context()); err != nil {
				t.Fatal(err)
			}
			if err := s.Logout(t.Context()); (err == nil) != (status == 200) {
				t.Fatal(status, err)
			}
		})
	}
}

func TestTunnelKeyLifetime(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"code":0,"data":{"isLogin":1}}`)
	}))
	defer srv.Close()
	s := newTLSTestSession(srv)
	s.Restore("test", "sid", nil)
	s.tunnelKey = "test-only"
	if _, err := s.Refresh(t.Context()); err != nil || s.TunnelKey() != "test-only" {
		t.Fatal("cookie-only refresh lost context", err)
	}
	s.Restore("test", "new", nil)
	if s.TunnelKey() != "" {
		t.Fatal("context leaked across sessions")
	}
}

func TestFailedTunnelKeyRotationInvalidatesSession(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "changed", Path: "/"})
		fmt.Fprint(w, `{"code":0,"data":{"isLogin":1,"antiMITMAttackData":{"challenge":"incomplete"}}}`)
	}))
	defer srv.Close()
	s := newTLSTestSession(srv)
	s.Restore("test", "sid", nil)
	s.tunnelKey = "test-only"
	if _, err := s.Refresh(t.Context()); !errors.Is(err, ErrSessionInvalid) || s.TunnelKey() != "" {
		t.Fatal("accepted failed context rotation", err)
	}
}
