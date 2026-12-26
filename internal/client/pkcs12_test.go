package client

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"software.sslmate.com/src/go-pkcs12"
	"uneasyconnect/internal/easyconnect"
)

func TestPKCS12Login(t *testing.T) {
	var posts atomic.Int32
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/por/login_auth.csp":
			fmt.Fprint(w, "<Auth><TwfID>start</TwfID><StartAuth>0</StartAuth></Auth>")
		case "/por/login_cert.csp":
			if len(r.TLS.PeerCertificates) == 0 {
				t.Error("missing client certificate")
			}
			posts.Add(1)
			fmt.Fprint(w, "<Auth><Result>1</Result></Auth>")
		default:
			t.Error("unexpected request")
		}
	}))
	s.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	s.StartTLS()
	defer s.Close()
	for _, test := range []struct{ file, pass string }{{"user.PFX", " a password "}, {"user.p12", ""}} {
		path := writeConfig(t, fmt.Sprintf("vpn: {protocol: easyconnect, server: %s, easyconnect: {login_method: cert, client_certificate: {cert: %s}}}\nnetwork: {mode: tun}\n", s.URL, test.file))
		data, err := pkcs12.Modern.Encode(s.TLS.Certificates[0].PrivateKey, s.Certificate(), nil, test.pass)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(filepath.Dir(path), test.file), data, 0600); err != nil {
			t.Fatal(err)
		}
		file, err := OpenProfile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err = file.Save(path); err != nil {
			t.Fatal(err)
		}
		cfg, err := loadConfig(path)
		if err != nil {
			t.Fatal(err)
		}
		opts := easyconnect.Options{Server: s.URL, Dialer: &net.Dialer{}, Timeout: time.Second, CertificateLogin: cfg.CertLogin, Insecure: true}
		if _, err = cfg.loadTLSFiles(&opts); err != nil {
			t.Fatal(err)
		}
		prompts := 0
		opts.ChallengeHandler = func(_ context.Context, ch easyconnect.Challenge) (string, error) {
			if ch.Kind != "cert-password" || ch.Message != "" {
				t.Fatal("bad prompt")
			}
			prompts++
			return test.pass, nil
		}
		c, err := easyconnect.New(opts)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Login(t.Context(), "", ""); err != nil {
			t.Fatal(err)
		}
		c.Close()
		if test.pass == "" {
			if prompts != 0 {
				t.Fatal("unnecessary prompt")
			}
			continue
		}
		if prompts != 1 {
			t.Fatal(prompts)
		}
		if _, err = opts.UnlockCert("wrong-secret"); err == nil || strings.Contains(err.Error(), "wrong-secret") {
			t.Fatal("bad password handling")
		}
		opts.NonInteractive = true
		c, err = easyconnect.New(opts)
		if err != nil {
			t.Fatal(err)
		}
		if err = c.Login(t.Context(), "", ""); err == nil || prompts != 1 {
			t.Fatal("unattended unlock")
		}
		c.Close()
		opts.NonInteractive = false
		opts.ChallengeHandler = func(context.Context, easyconnect.Challenge) (string, error) { return "", context.Canceled }
		c, err = easyconnect.New(opts)
		if err != nil {
			t.Fatal(err)
		}
		if err = c.Login(t.Context(), "", ""); !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		c.Close()
	}
	if posts.Load() != 2 {
		t.Fatal("unexpected certificate submissions")
	}
}
