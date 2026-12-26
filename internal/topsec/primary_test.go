package topsec

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"uneasyconnect/internal/easyconnect"
)

const ngConfig = `{"Ret":0,"user_param":{"vpn_version":"ngvone","sm_priority":"SM4","compress":"off"},"net_param":{"vip_v4":"10.1.2.3","vip_mask":"255.255.255.0","dns1_v4":"10.1.2.1"}}`

func primaryGateway(t *testing.T, method, extra string, handle http.HandlerFunc) *Client {
	t.Helper()
	policy := strings.ReplaceAll(string(fixture(t)), `protocol:"1"`, `protocol:"0"`)
	policy = strings.Replace(policy, `pswd:"on"`, `pswd:"off"`, 1)
	policy = strings.Replace(policy, "{", "{"+extra, 1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Error(err)
		}
		switch r.URL.Path {
		case "/vone/login/auth_param":
			if len(r.TLS.PeerCertificates) > 0 {
				t.Error("sent certificate in probe")
			}
			fmt.Fprint(w, policy)
		case "/":
			http.SetCookie(w, &http.Cookie{Name: "portal", Value: "bound", Path: "/"})
		case "/vone/login/get_config_info":
			sid, err := r.Cookie(sessionCookie)
			if err != nil || sid.Value != "final-session" || r.Method != "POST" || r.PostForm.Encode() != "HASH=&TYPE=all" {
				t.Error("wrong session/config request")
			}
			fmt.Fprint(w, ngConfig)
		default:
			if _, err := r.Cookie("portal"); err != nil {
				t.Error("lost portal cookie")
			}
			handle(w, r)
		}
	}))
	srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	opts := easyconnect.Options{Server: srv.URL, RootCAs: roots, Dialer: &net.Dialer{}, Timeout: 3 * time.Second}
	c, err := NewWithMethod(opts, method)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.SetDeviceID("00112233445566778899aabbccddeeff"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}

func TestNGPrimarySMS(t *testing.T) {
	var n atomic.Int32
	image, err := encodeQR("test")
	if err != nil {
		t.Fatal(err)
	}
	c := primaryGateway(t, "sms", "", func(w http.ResponseWriter, r *http.Request) {
		f := r.PostForm
		if r.URL.Path == "/vone/login/gid" {
			http.SetCookie(w, &http.Cookie{Name: "cgid", Value: "captcha", Path: "/"})
			w.Write(image)
			return
		}
		if r.Method != "POST" || f.Get("U") != "user" || f.Get("Base64_U") != "dXNlcg==" || f.Get("S_CODE") == "" || f.Has("P") {
			t.Error("wrong SMS request")
		}
		switch n.Add(1) {
		case 1:
			if r.URL.Path != "/vone/login/send_sms" || !f.Has("hash") || f.Has("Gid") {
				t.Error("wrong send")
			}
			fmt.Fprint(w, `{"Ret":-40016}`)
		case 2:
			if _, err := r.Cookie("cgid"); err != nil || r.URL.Path != "/vone/login/send_sms" || f.Get("Gid") != "AB" || !f.Has("HASH") {
				t.Error("missing captcha")
			}
			http.SetCookie(w, &http.Cookie{Name: "topsecsvkkk", Value: "identity", Path: "/"})
			fmt.Fprint(w, `{"Ret":"0","sms_valid_time":"45"}`)
		case 3:
			if _, err := r.Cookie("topsecsvkkk"); err != nil || r.URL.Path != "/vone/login/sms" || f.Get("gid") != "AB" || f.Get("sms") != "123456" || !f.Has("hash") {
				t.Error("invalid continuation")
			}
			fmt.Fprint(w, loginOK)
		default:
			t.Error("unexpected SMS retry")
		}
	})
	c.opts.ChallengeHandler = func(ctx context.Context, ch easyconnect.Challenge) (string, error) {
		if ch.Kind != "sms" || time.Until(ch.CodeExpiresAt) < 40*time.Second {
			t.Fatal("bad prompt")
		}
		return "123456", nil
	}
	if err := c.Login(t.Context(), "user", "", nil); err == nil || !c.CaptchaPending() {
		t.Fatal(err)
	}
	if _, err := c.FetchCaptcha(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	if err := c.LoginWithCaptcha(t.Context(), "user", "", "AB", nil); err != nil || c.session != "final-session" || n.Load() != 3 {
		t.Fatal(err)
	}
}

// A version and session can arrive before the actual tunnel configuration.
func TestNGPartialLoginConfig(t *testing.T) {
	c := primaryGateway(t, "sms", "", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/vone/login/send_sms":
			fmt.Fprint(w, `{"Ret":0}`)
		case "/vone/login/sms":
			fmt.Fprint(w, `{"Ret":0,"user_param":{"vpn_version":"ngvone","topafasfasfassession_id":"final-session"}}`)
		default:
			t.Error("unexpected login request")
		}
	})
	c.opts.ChallengeHandler = func(context.Context, easyconnect.Challenge) (string, error) { return "123456", nil }
	if err := c.Login(t.Context(), "user", "", nil); err != nil {
		t.Fatal(err)
	}
	if dns, err := c.AssignedDNS(); err != nil || len(dns) != 1 {
		t.Fatal("missing authenticated network configuration", err)
	}
}

func TestNGExpiredSessionCookie(t *testing.T) {
	expired := &http.Cookie{Name: sessionCookie, Value: "expired-session", Expires: time.Now().Add(-time.Hour)}
	if _, err := resolveSession([]*http.Cookie{expired}); err == nil {
		t.Fatal("accepted expired session cookie")
	}
}
