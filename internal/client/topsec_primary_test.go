package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/emmansun/gmsm/pkcs8"
	"github.com/emmansun/gmsm/sm2"
	"github.com/emmansun/gmsm/smx509"
	"software.sslmate.com/src/go-pkcs12"
	"uneasyconnect/internal/easyconnect"
)

func TestTopsecPrimaryProfiles(t *testing.T) {
	for _, tc := range []struct {
		method, vpn, options string
		valid                bool
	}{
		{"sms", ", username: '13900000000'", "", true},
		{"sms", "", "", false},
		{"sms", ", username: abc, password: {env: VPN_PASSWORD}", "", false},
		{"oauth2", "", "", true}, {"dingtalk", "", "", true}, {"qywechat", "", "", true}, {"qrcode", "", "", true},
		{"qrcode", ", username: abc", "", false},
		{"qrcode", ", totp_code: {env: VPN_TOTP_CODE}", "", false},
		{"cert", "", ", client_certificate: {cert: client.pfx}", true},
		{"cert", "", ", client_certificate: {cert: client.pem}", false},
		{"cert", "", ", client_certificate: {cert: client.p12, key: secret.key}", false},
		{"twofactor", ", password: abc", ", client_certificate: {cert: client.pem, key: secret.key}", true},
		{"twofactor", "", ", client_certificate: {cert: client.pfx}", false},
		{"qrcode", "", ", client_certificate: {cert: client.pfx}", false},
		{"unsupported", "", "", false},
	} {
		profile := fmt.Sprintf("vpn: {protocol: topsec, server: https://vpn.example, topsec: {login_method: %s%s}%s}\nnetwork: {mode: tun}\n", tc.method, tc.options, tc.vpn)
		cfg, err := loadConfig(writeConfig(t, profile))
		if tc.valid != (err == nil) || err == nil && (cfg.TopsecMethod != tc.method || cfg.CertLogin) {
			t.Errorf("%s %s %s %v", tc.method, tc.vpn, tc.options, err)
		}
		if tc.valid && (&TopsecOptions{LoginMethod: tc.method}).RequiresVerification() {
			if _, err := loadConfig(writeConfig(t, profile+"connection: {tls: {verify: false}}\n")); err == nil {
				t.Error("accepted insecure " + tc.method)
			}
		}
	}
}

func TestTopsecProtectedFiles(t *testing.T) {
	const pass = " pin-test "
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	rsaBundle, err := pkcs12.Modern.Encode(server.TLS.Certificates[0].PrivateKey, server.Certificate(), nil, pass)
	if err != nil {
		t.Fatal(err)
	}
	key, err := sm2.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	cert, err := smx509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	der, err := pkcs8.MarshalPrivateKey(key, []byte(pass), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{"client.PFX", "client.pem"} {
		opts := "cert: " + file
		if file == "client.pem" {
			opts += ", key: private.key"
		}
		path := writeConfig(t, fmt.Sprintf("vpn: {protocol: topsec, server: https://vpn.example, topsec: {login_method: cert, client_certificate: {%s}}}\nnetwork: {mode: tun}\n", opts))
		cfg, err := loadConfig(path)
		if err != nil {
			t.Fatal(err)
		}
		probe, err := runtimeConfig(t.Context(), mustReadTopsecProfile(t, path), path, "probe", "", false, nil)
		if err != nil || probe.ClientCert != "" || probe.ClientKey != "" {
			t.Fatal("probe attempted to use certificate", err)
		}
		for name, contents := range map[string][]byte{
			"client.PFX":  rsaBundle,
			"client.pem":  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}),
			"private.key": pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: der}),
		} {
			if err := os.WriteFile(filepath.Join(filepath.Dir(path), name), contents, 0600); err != nil {
				t.Fatal(err)
			}
		}
		f, err := OpenProfile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err = f.Save(path); err != nil {
			t.Fatal(err)
		}
		f.ResolvePaths()
		if f.VPN.Topsec.Certificate.Cert != cfg.ClientCert || f.VPN.Topsec.Certificate.Key != cfg.ClientKey {
			t.Fatal("wrong certificate import paths")
		}
		var options easyconnect.Options
		if _, err = cfg.loadTLSFiles(&options); err != nil || options.UnlockCert == nil || options.Certificate != nil {
			t.Fatal("unlock was not deferred", err)
		}
		if _, err = options.UnlockCert("wrong"); err == nil || strings.Contains(err.Error(), "wrong") {
			t.Error("accepted bad pin")
		}
		pair, err := options.UnlockCert(pass)
		if err != nil || pair == nil || bytes.Contains(mustReadTopsecProfile(t, path), []byte(pass)) {
			t.Fatal("bad unlock", err)
		}
		if file == "client.pem" && !key.Equal(pair.PrivateKey) {
			t.Error("wrong SM2 key")
		}
	}
}

func mustReadTopsecProfile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestTopsecSSOTerminal(t *testing.T) {
	ch := easyconnect.Challenge{Kind: "topsec-sso", LoginURL: "https://vpn.example/sso?random=example", WaitForQR: func(func()) error { return nil }}
	var out bytes.Buffer
	if answer, err := terminalTopsecSSO(ch, false, &out); answer != "确认" || err != nil || !strings.Contains(out.String(), ch.LoginURL) {
		t.Fatal("no manual link", err)
	}
	ch.WaitForQR = func(func()) error { return context.Canceled }
	if answer, err := terminalTopsecSSO(ch, false, &out); answer != "" || !errors.Is(err, context.Canceled) {
		t.Fatal("ignored cancellation")
	}
}
