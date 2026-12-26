package auth

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"uneasyconnect/internal/atrustspa"
	"uneasyconnect/internal/diagnostic"
)

func TestSPAResponseRetainsGatewayIdentity(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	defer srv.Close()
	udp, err := net.ListenPacket("udp4", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	d, err := atrustspa.New(udp.LocalAddr().String(), "j7vU-uv2V-GrJu", "", (&net.Dialer{}).DialContext)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	s := NewSessionContext(t.Context(), strings.TrimPrefix(srv.URL, "https://"), nil, d.DialContext)
	defer s.Close()
	s.ConfigureTLS(&tls.Config{RootCAs: roots})
	s.EnableSPA("127.0.0.1", nil)
	for range 2 {
		req, _ := http.NewRequest("GET", srv.URL+authConfigPath, nil)
		resp, err := s.request(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		leaf, origin := s.spaResponsePeer(resp, http.MethodGet, authConfigPath)
		if origin != "ca" || !leaf.Equal(srv.Certificate()) {
			t.Fatal("missing verified SPA peer")
		}
	}
}

func TestSPAAccessRetriesOnlyManifest(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/public/manifest" || r.Method != "GET" {
			t.Error("unexpected request")
		}
		switch calls.Add(1) {
		case 1:
			select {
			case <-r.Context().Done():
			case <-time.After(6 * time.Second):
				t.Error("first request not cancelled")
			}
		case 2:
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			w.Write([]byte(`{"code":0,"data":{"server":"aTrust"}}`))
		}
	}))
	defer srv.Close()
	s := NewSessionContext(t.Context(), strings.TrimPrefix(srv.URL, "https://"), nil)
	defer s.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	s.ConfigureTLS(&tls.Config{RootCAs: roots})
	if err := s.CheckSPAAccess(t.Context()); err != nil || calls.Load() != 3 {
		t.Fatal(err, calls.Load())
	}
}

func TestSPAResourceSeedStatus(t *testing.T) {
	for body, want := range map[string]string{
		`{"code":0,"data":{}}`:                                              "absent",
		`{"code":0,"data":{"spaSeed":null}}`:                                "absent",
		`{"code":0,"data":{"spaSeed":{"code":0,"data":{}}}}`:                "empty",
		`{"code":0,"data":{"spaSeed":{"code":0,"data":{"seed":"opaque"}}}}`: "present",
		`{"code":0,"data":{"spaSeed":{"code":2,"message":"private"}}}`:      "module_error",
		`{"code":1,"data":{"spaSeed":{"code":0}}}`:                          "resource_error",
		`{"code":0,"data":{"spaSeed":{"data":{"seed":"opaque"}}}}`:          "invalid",
		`{"code":0,"data":{"spaSeed":`:                                      "invalid",
	} {
		if got := spaResourceSeedStatus([]byte(body)); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestSPAAuthConfigPolicyRecognition(t *testing.T) {
	const encrypted = `{"enable":1,"encryptedConf":"private-conf","sign":"private-signature"}`
	for _, tc := range []struct{ raw, want string }{
		{encrypted, "encrypted"},
		{`{"enable":0}`, "reported_disabled"},
		{`{"enable":"0","proxyAddresses":["private-address"]}`, "reported_disabled"},
		{`{"encryptedConf":"private-conf"}`, "incomplete"},
		{`{"periodTimeSecs":40,"proxyAddresses":["private-address"]}`, "incomplete"},
		{`{"encryptedConf":42,"sign":"private-signature"}`, "invalid"},
		{`{"enable":{},"sign":"private-signature"}`, "invalid"},
	} {
		if got := spaPolicyEnvelopeStatus([]byte(tc.raw)); got != tc.want {
			t.Errorf("got %s, want %s", got, tc.want)
		}
	}
	var calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/passport/v1/public/authConfig" || r.Method != http.MethodGet {
			t.Error("unexpected independent request")
		}
		policy := encrypted
		if calls.Add(1) == 3 {
			policy = `{"sign":[],"proxyAddresses":["private-address"]}`
		}
		io.WriteString(w, `{"code":0,"data":{"isLogin":1,"udpSpa":`+policy+`}}`)
	}))
	defer srv.Close()
	var events strings.Builder
	ctx := diagnostic.Start(diagnostic.WithSink(t.Context(), func(event string) { events.WriteString(event) }), "atrust")
	s := NewSessionContext(ctx, strings.TrimPrefix(srv.URL, "https://"), nil)
	defer s.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	s.ConfigureTLS(&tls.Config{RootCAs: roots})
	if _, _, err := s.authConfig(false, true); err != nil || strings.Contains(events.String(), "policy=") {
		t.Fatal("unexpected handling with SPA disabled", err)
	}
	s.EnableSPA("127.0.0.1", nil)
	if _, _, err := s.authConfig(false, true); err != nil {
		t.Fatal(err)
	}
	s.Restore("device", "test", nil)
	if _, err := s.Refresh(ctx); err != nil {
		t.Fatal("malformed SPA envelope interrupted refresh", err)
	}
	log := events.String()
	if calls.Load() != 3 || !strings.Contains(log, "refresh=false policy=encrypted") ||
		!strings.Contains(log, "refresh=true policy=invalid") ||
		strings.Count(log, "verification=unsupported action=ignored") != 2 || strings.Contains(log, "private-") {
		t.Fatal("missing or unsafe policy diagnostics")
	}
}

func TestSPAResourceDoesNotAcknowledgeOrLogSeed(t *testing.T) {
	const body = `{"code":0,"data":{"spaSeed":{"code":0,"data":{"seed":"private-value"}}}}`
	var calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path != "/controller/v1/user/clientResource" || r.Method != "POST" {
			t.Error("unexpected request")
		}
		b, err := io.ReadAll(r.Body)
		if err != nil || strings.Contains(string(b), "spaSeed") {
			t.Error("unexpected seed request")
		}
		io.WriteString(w, body)
	}))
	defer srv.Close()
	var events strings.Builder
	ctx := diagnostic.Start(diagnostic.WithSink(t.Context(), func(event string) { events.WriteString(event) }), "atrust")
	s := NewSessionContext(ctx, strings.TrimPrefix(srv.URL, "https://"), nil, (&net.Dialer{}).DialContext)
	defer s.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	s.ConfigureTLS(&tls.Config{RootCAs: roots})
	s.Restore("device", "sid", nil)
	s.EnableSPA("127.0.0.1", nil)
	raw, err := s.ClientResource()
	if err != nil || string(raw) != body || calls.Load() != 1 {
		t.Fatalf("resource request failed or repeated: %v", err)
	}
	if strings.Contains(events.String(), "private-value") || !strings.Contains(events.String(), "resource_seed=present exchange=unsupported") {
		t.Fatal("unsafe or missing resource diagnostic")
	}
}

func TestSPAManifestBeforeLogin(t *testing.T) {
	if err := checkSPAManifest([]byte(`{"code":0,"data":{"server":"Sangfor aTrust"}}`)); err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{`{}`, `{"code":0}`, `{"data":{"server":"aTrust"}}`, `{"code":1,"data":{"server":"aTrust"}}`, `{"code":0,"data":{"server":"something else"}}`} {
		if err := checkSPAManifest([]byte(m)); err == nil {
			t.Error("unrecognized server accepted")
		}
	}
}
