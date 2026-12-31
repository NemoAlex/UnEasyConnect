package auth

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func newTestSession(server string) *Session {
	return NewSessionContext(context.Background(), server, nil)
}

func newTLSTestSession(server *httptest.Server) *Session {
	return newTestSession(strings.TrimPrefix(server.URL, "https://"))
}

func TestConfigureTLSClonesCallerPolicy(t *testing.T) {
	session := newTestSession("vpn.example.com")
	defer session.Close()
	policy := &tls.Config{ServerName: "vpn.example.com", MinVersion: tls.VersionTLS12}
	session.ConfigureTLS(policy, nil)
	policy.ServerName = "changed.invalid"
	got := session.client.Transport.(*http.Transport).TLSClientConfig
	if got.ServerName != "vpn.example.com" || got.MinVersion != tls.VersionTLS12 || got.InsecureSkipVerify || got.KeyLogWriter != nil {
		t.Fatal("session did not retain an independent TLS policy with key logging disabled")
	}
}
