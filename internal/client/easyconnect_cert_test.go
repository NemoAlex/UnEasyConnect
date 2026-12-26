package client

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestEasyConnectCertLogin(t *testing.T) {
	var count atomic.Int32
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		switch r.URL.Path {
		case "/por/login_auth.csp":
			if len(r.TLS.PeerCertificates) != 0 {
				t.Error("certificate sent on initial GET")
			}
			fmt.Fprint(w, "<Auth><StartAuth>0</StartAuth><Deny_normal_user>1</Deny_normal_user><TwfID>start</TwfID></Auth>")
		case "/por/login_cert.csp":
			if r.Method != "POST" || r.Header.Get("Cookie") != "TWFID=start" || len(r.TLS.PeerCertificates) == 0 || r.ContentLength > 0 {
				t.Error("certificate exchange")
			}
			fmt.Fprint(w, "<Auth><ErrorCode>2</ErrorCode><NextAuth>7</NextAuth><TwfID>next</TwfID></Auth>")
		case "/por/login_token.csp":
			if len(r.TLS.PeerCertificates) > 0 || r.Header.Get("Cookie") != "TWFID=next" || r.FormValue("svpn_inputtoken") != "012345" {
				t.Error("certificate leaked or missing OTP")
			}
			fmt.Fprint(w, "<Auth><ErrorCode>1</ErrorCode><Result>1</Result></Auth>")
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
		}
	}))
	s.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	s.StartTLS()
	defer s.Close()
	path := writeConfig(t, fmt.Sprintf(`vpn:
  protocol: easyconnect
  server: %s
  totp_code: "012345"
  easyconnect:
    login_method: cert
    client_certificate: {cert: client.pem, key: client.key}
connection: {tls: {ca: client.pem}}
network: {mode: tun}
`, s.URL))
	cert := s.TLS.Certificates[0]
	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	for name, block := range map[string]*pem.Block{"client.pem": {Type: "CERTIFICATE", Bytes: cert.Certificate[0]}, "client.key": {Type: "PRIVATE KEY", Bytes: key}} {
		if err := os.WriteFile(filepath.Join(filepath.Dir(path), name), pem.EncodeToMemory(block), 0600); err != nil {
			t.Fatal(err)
		}
	}
	f, err := OpenProfile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Save(path); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	if err := Run(t.Context(), []string{"debug", "login", "-config", path}, &out); err != nil || count.Load() != 3 {
		t.Fatal(err, count.Load())
	}
}

func TestEasyConnectCertValidation(t *testing.T) {
	for _, s := range []string{
		"vpn: {protocol: easyconnect, server: https://test.invalid, easyconnect: {login_method: cert}}",
		"vpn: {protocol: easyconnect, server: https://test.invalid, password: stale, easyconnect: {login_method: cert, client_certificate: {cert: a, key: b}}}",
		"vpn: {protocol: easyconnect, server: https://test.invalid, easyconnect: {login_method: cert, client_certificate: {cert: a, key: b}}}\nconnection: {tls: {verify: false}}",
		strings.Replace(minimalConfig, "  username:", "  easyconnect: {login_method: unknown}\n  username:", 1),
	} {
		if _, err := loadConfig(writeConfig(t, s)); err == nil {
			t.Fatal("invalid method or credentials accepted")
		}
	}
}
