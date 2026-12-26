package topsec

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/emmansun/gmsm/sm2"
	"uneasyconnect/internal/easyconnect"
)

func TestNGFileCertificate(t *testing.T) {
	signer := httptest.NewTLSServer(http.NotFoundHandler())
	defer signer.Close()
	pair := signer.TLS.Certificates[0]
	for _, tc := range []struct{ method, user string }{{"cert", ""}, {"twofactor", "user"}, {"twofactor", ""}} {
		t.Run(tc.method+tc.user, func(t *testing.T) {
			var count atomic.Int32
			c := primaryGateway(t, tc.method, "", func(w http.ResponseWriter, r *http.Request) {
				path := "/vone/login/" + tc.method
				if len(r.TLS.PeerCertificates) == 0 {
					t.Error("no certificate")
				}
				switch count.Add(1) {
				case 1:
					if r.Method != "GET" || r.URL.Path != path || tc.method == "cert" && r.URL.RawQuery != "" {
						t.Error("bad start")
					}
					if tc.method == "twofactor" && (r.Form.Get("P") != "cGFzcw==" || r.Form.Get("U") != base64.StdEncoding.EncodeToString([]byte(tc.user))) {
						t.Error("bad credentials")
					}
					w.Header().Set("X-sv-ret", "-4")
					w.Header().Set("SV-CHALLENGE-CERT", `"nonce"`)
					w.Header().Set("SV-CHALLENGE-KEY", "state")
				case 2:
					f := r.PostForm
					if r.Method != "POST" || r.URL.Path != path+"_auth_step3" || f.Get("SV-CHALLENGE-KEY") != "state" || f.Get("SV-Client-Cert") != base64.StdEncoding.EncodeToString(pair.Certificate[0]) || f.Get("S_CODE") == "" {
						t.Error("wrong signature form")
					}
					sig, err := base64.StdEncoding.DecodeString(f.Get("SV-Client-Sign"))
					digest := sha256.Sum256([]byte("QAZwsx201765nonce"))
					if err != nil || rsa.VerifyPKCS1v15(signer.Certificate().PublicKey.(*rsa.PublicKey), crypto.SHA256, digest[:], sig) != nil {
						t.Error("bad signature")
					}
					if tc.method == "cert" && f.Has("P") || tc.method == "twofactor" && f.Get("P") != "cGFzcw==" {
						t.Error("unexpected password")
					}
					if tc.method == "twofactor" {
						http.SetCookie(w, &http.Cookie{Name: "Challenge_state", Value: "pending", Path: "/"})
					}
					fmt.Fprint(w, `{"Ret":-40039}`)
				case 3:
					if r.URL.Path != path || r.Method != "POST" || len(r.PostForm) != 2 {
						t.Error("bad OTP request")
					}
					if tc.method == "cert" && r.PostForm.Get("SMS") != "123456" || tc.method == "twofactor" && (r.PostForm.Get("radius_SMS") != "123456" || r.PostForm.Get("radius_challenge_state") != "pending") {
						t.Error("bad code")
					}
					http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "final-session", Path: "/"})
					fmt.Fprint(w, ngConfig)
				default:
					t.Error("too many auth requests")
				}
			})
			c.opts.UnlockCert = func(pass string) (*tls.Certificate, error) {
				if pass != " secret " {
					t.Error("trimmed PIN")
				}
				return &pair, nil
			}
			c.opts.ChallengeHandler = func(ctx context.Context, ch easyconnect.Challenge) (string, error) {
				if ch.Kind == "cert-password" {
					return " secret ", nil
				}
				if tc.method == "cert" && ch.Kind != "sms" || tc.method == "twofactor" && ch.Kind != "radius" {
					t.Error("bad challenge")
				}
				return "123456", nil
			}
			if err := c.Login(t.Context(), tc.user, "pass", nil); err != nil || c.session != "final-session" || count.Load() != 3 {
				t.Fatal(err)
			}
		})
	}
}

func TestNGSM2Signature(t *testing.T) {
	key, err := sm2.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := signCertificateChallenge(key, "sample")
	if err != nil || !sm2.VerifyASN1WithSM2(&key.PublicKey, nil, []byte("QAZwsx201765sample"), sig) {
		t.Fatal("bad SM2 signature", err)
	}
}

func TestNGCertificateStop(t *testing.T) {
	for _, method := range []string{"cert", "twofactor", "dingtalk", "qywechat"} {
		if _, err := NewWithMethod(easyconnect.Options{Insecure: true}, method); err == nil {
			t.Fatal("accepted unverified gateway")
		}
	}
	for _, data := range []string{`{}`, `{"SV-CHALLENGE-CERT":"nonce"}`, `{"SV-CHALLENGE-CERT":"bad\n","SV-CHALLENGE-KEY":"value"}`} {
		if _, _, err := certChallenge([]byte(data), nil); err == nil {
			t.Error("accepted invalid challenge")
		}
	}
	h := http.Header{}
	h.Set("X-sv-ret", "0")
	if _, err := responseStatus([]byte(`{"ret":-4}`), h); err == nil {
		t.Error("accepted conflicting status")
	}
}
