package auth

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"uneasyconnect/internal/diagnostic"
)

func TestSPAActivationExchange(t *testing.T) {
	const code = "111111111c"
	const seed = "issued-credential-for-local-tests"
	hash := sha256.Sum256([]byte(code))
	material := []byte(hex.EncodeToString(hash[:]))
	block, _ := aes.NewCipher(material[:32])
	n := aes.BlockSize - len(seed)%aes.BlockSize
	b := append([]byte(seed), bytes.Repeat([]byte{byte(n)}, n)...)
	cipher.NewCBCEncrypter(block, material[48:]).CryptBlocks(b, b)
	payload := hex.EncodeToString(b)
	for _, tc := range []struct {
		name, result string
	}{
		{"success", "confirmed"}, {"lost", "unconfirmed"}, {"redirect", "unconfirmed"}, {"denied", "unconfirmed"}, {"revoked", "unconfirmed"},
		{"storage", "save_failed"}, {"untrusted", "ignored"}, {"corrupt", "invalid"}, {"other_module", "ignored"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var saved, notified, reads atomic.Int32
			issued := tc.result == "confirmed" || tc.result == "unconfirmed"
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "POST" {
					t.Error("unexpected method")
				}
				switch r.URL.Path {
				case clientResourcePath:
					round := reads.Add(1)
					body, _ := io.ReadAll(r.Body)
					var req struct{ ResourceType map[string]json.RawMessage }
					if json.Unmarshal(body, &req) != nil || bytes.Contains(body, []byte(code)) {
						t.Error("unsafe resource request")
					}
					if round == 1 && tc.name != "untrusted" {
						if string(req.ResourceType["spaSeed"]) != `{"seedID":"11111"}` {
							t.Error("missing activation module")
						}
					} else if req.ResourceType["spaSeed"] != nil {
						t.Error("repeated exchange or unverified request")
					}
					if round == 1 {
						http.SetCookie(w, &http.Cookie{Name: "sid", Value: "updated", Path: "/"})
					}
					field, value := "spaSeed", payload
					if tc.name == "corrupt" {
						value = value[:len(value)-2]
					}
					if tc.name == "other_module" {
						field = "seed"
					}
					fmt.Fprintf(w, `{"code":0,"data":{"spaSeed":{"code":0,"data":{%q:%q}},"appList":{"code":0,"data":{"appInfo":[]}}}}`, field, value)
				case spaConfirmPath:
					notified.Add(1)
					cookie, err := r.Cookie("sid")
					if err != nil || cookie.Value != "updated" || saved.Load() != 1 {
						t.Error("confirmation before save or stale SID")
					}
					var ack map[string]string
					if json.NewDecoder(r.Body).Decode(&ack) != nil || len(ack) != 2 || ack["spaID"] != "11111" || ack["tmpSPASeed"] != code {
						t.Error("bad confirmation")
					}
					switch tc.name {
					case "redirect":
						http.Redirect(w, r, "/other", 307)
					case "lost":
						panic(http.ErrAbortHandler)
					case "revoked":
						http.SetCookie(w, &http.Cookie{Name: "sid", Value: "", MaxAge: -1, Path: "/"})
						io.WriteString(w, `{"code":0}`)
					case "denied":
						io.WriteString(w, `{"code":7}`)
					default:
						http.SetCookie(w, &http.Cookie{Name: "sid", Value: "final", Path: "/"})
						io.WriteString(w, `{"code":0}`)
					}
				default:
					t.Error("unexpected redirect")
				}
			}))
			defer srv.Close()
			var events strings.Builder
			ctx := diagnostic.Start(diagnostic.WithSink(t.Context(), func(line string) { events.WriteString(line) }), "atrust")
			s := NewSessionContext(ctx, strings.TrimPrefix(srv.URL, "https://"), nil, (&net.Dialer{}).DialContext)
			defer s.Close()
			roots := x509.NewCertPool()
			roots.AddCert(srv.Certificate())
			s.ConfigureTLS(&tls.Config{RootCAs: roots, InsecureSkipVerify: tc.name == "untrusted"}, nil)
			s.Restore("device", "test", nil)
			s.EnableSPA("127.0.0.1")
			s.EnableSPAActivation(code, func(got string) error {
				if got != seed {
					t.Error("issued credential mismatch")
				}
				if tc.name == "storage" {
					return errors.New("disk full")
				}
				saved.Add(1)
				return nil
			})
			raw, err := s.ClientResource()
			if tc.name == "revoked" {
				if !errors.Is(err, ErrSessionInvalid) {
					t.Fatal("revocation ignored")
				}
			} else if err != nil || !bytes.Contains(raw, []byte("appList")) {
				t.Fatal("resource interrupted", err)
			}
			if (saved.Load() == 1) != issued || notified.Load() != saved.Load() {
				t.Error("unexpected exchange")
			}
			if tc.name == "success" {
				if snap, err := s.Snapshot(); err != nil || snap.SID != "final" {
					t.Fatal("lost SID update")
				}
			}
			if !strings.Contains(events.String(), "exchange="+tc.result) {
				t.Error("missing result")
			}
			for _, secret := range []string{payload[:24], seed, code[:5]} {
				if strings.Contains(events.String(), secret) {
					t.Error("credential in diagnostics")
				}
			}
			if issued && tc.name != "revoked" {
				if _, err := s.RefreshAppList(ctx); err != nil || notified.Load() != 1 {
					t.Error("replayed exchange", err)
				}
			}
		})
	}
}
