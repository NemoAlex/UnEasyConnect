package atrust

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"uneasyconnect/internal/atrustref/client/authchallenge"
)

func TestDeviceRejectsMissingIdentity(t *testing.T) {
	for _, d := range []Device{
		{}, {ID: "invalid"},
		{ID: strings.Repeat("0", 32), MACAddresses: []string{"00:00:00:00:00:00"}},
		{ID: strings.Repeat("f", 32), MACAddresses: []string{"00:00:00:00:00:00"}},
		{ID: strings.Repeat("f", 32), MACAddresses: []string{"ff:ff:ff:ff:ff:ff"}},
		{ID: strings.Repeat("g", 32), MACAddresses: []string{"invalid"}},
	} {
		if !errors.Is(d.Validate(), ErrDevice) {
			t.Fatal("accepted missing or placeholder identity")
		}
	}
}

func TestManualCodes(t *testing.T) {
	for _, kind := range []CodeKind{SMS, TOTP} {
		t.Run(string(kind), func(t *testing.T) {
			h := NewCodeHandler(t.Context(), func(ctx context.Context, k CodeKind) (string, error) {
				if ctx != t.Context() || k != kind {
					t.Fatal("attempt mismatch")
				}
				return "012345", nil
			})
			r, err := h.HandleCodeChallenge(Challenge{Kind: kind, CanSkipSecondaryAuth: true, CanRebindTOTP: true})
			if err != nil || r.SkipSecondaryAuth || r.Code != "012345" {
				t.Fatal("manual code failed")
			}
		})
	}
}

func TestLateCodesDiscarded(t *testing.T) {
	for _, kind := range []CodeKind{SMS, TOTP} {
		ctx, cancel := context.WithCancel(t.Context())
		calls := 0
		h := NewCodeHandler(ctx, func(context.Context, CodeKind) (string, error) { calls++; cancel(); return "012345", nil })
		for range 2 {
			r, err := h.HandleCodeChallenge(Challenge{Kind: kind})
			if !errors.Is(err, context.Canceled) || r.Code != "" || r.SkipSecondaryAuth {
				t.Fatal("returned a canceled code")
			}
		}
		if calls != 1 {
			t.Fatal("prompt started after cancellation")
		}
	}
}

func TestPromptFailureRedacted(t *testing.T) {
	h := NewCodeHandler(t.Context(), func(context.Context, CodeKind) (string, error) {
		return "marker", errors.New("marker")
	})
	if r, err := h.HandleCodeChallenge(Challenge{Kind: SMS}); err != ErrPrompt || r.Code != "" {
		t.Fatal("callback output leaked")
	}
	h = NewCodeHandler(t.Context(), nil)
	if _, err := h.HandleCodeChallenge(Challenge{Kind: SMS}); err != ErrPrompt {
		t.Fatal("missing callback")
	}
}

func TestUnsupportedChallenges(t *testing.T) {
	h := NewCodeHandler(t.Context(), func(context.Context, CodeKind) (string, error) {
		t.Fatal("prompted for unsupported challenge")
		return "", nil
	})
	for _, ch := range []Challenge{{Kind: "radius"}, {Kind: "bind-totp"}, {Kind: "device"}, {Kind: "unknown"}, {Kind: SMS, Image: []byte("challenge")}, {Kind: TOTP, Choices: []string{"rebind"}}} {
		if _, err := h.HandleCodeChallenge(ch); !errors.Is(err, ErrUnsupported) {
			t.Fatal("unsupported challenge")
		}
	}
	if _, err := h.HandleTextCaptcha(authchallenge.TextCaptchaChallenge{}); err == nil {
		t.Fatal("captcha")
	}
	if _, err := h.HandleClickCaptcha(authchallenge.ClickCaptchaChallenge{}); err == nil {
		t.Fatal("click captcha")
	}
	if _, err := h.HandleExternalLogin(authchallenge.ExternalLoginChallenge{}); err == nil {
		t.Fatal("external login")
	}
	for _, value := range []string{"", "/rebind", "/skip", " 000000", "00000", "0123456"} {
		h = NewCodeHandler(t.Context(), func(context.Context, CodeKind) (string, error) { return value, nil })
		if r, err := h.HandleCodeChallenge(Challenge{Kind: TOTP}); !errors.Is(err, ErrCode) || r.Code != "" {
			t.Fatal("invalid code")
		}
	}
}

func TestProbeTLS(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.RequestURI() != "/passport/v1/public/authConfig?needTicket=0" || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Error("unexpected probe request")
		}
		io.WriteString(w, `{"code":0,"data":{"authServerInfoList":[{"authType":"auth/psw","loginDomain":"one"},{"authType":"auth/cas","loginDomain":"private"},{"authType":"auth/psw","loginDomain":""}]}}`)
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	defer srv.Close()
	if _, err := ProbePasswordDomains(t.Context(), srv.URL); !errors.Is(err, ErrTLS) {
		t.Fatalf("untrusted leaf: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}}
	defer tr.CloseIdleConnections()
	if _, err := probe(t.Context(), "https://wrong.invalid", tr); !errors.Is(err, ErrTLS) {
		t.Fatalf("wrong hostname: %v", err)
	}
	d, err := probe(t.Context(), srv.URL, tr)
	if err != nil || !slices.Equal(d, []string{"one", ""}) {
		t.Fatalf("trusted: %v", err)
	}
	for _, domain := range []string{"one", ""} {
		if err := d.ValidateSelection(domain); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.ValidateSelection("private"); err == nil {
		t.Fatal("non-password domain")
	}
}

func TestRejectInvalidOrigin(t *testing.T) {
	for _, u := range []string{"", "http://invalid", "https://user:marker@invalid", "https://invalid/redirect", "https://invalid?token=marker", "https://invalid#marker", "https://:443"} {
		if _, err := ProbePasswordDomains(t.Context(), u); !errors.Is(err, ErrOrigin) {
			t.Fatalf("origin error: %v", err)
		}
	}
}

func TestProbeStops(t *testing.T) {
	for _, body := range []string{
		"redirect", "marker", `{"code":1,"message":"marker"}`,
		`{"code":0,"data":{"authServerInfoList":[{"authType":"auth/psw","loginDomain":"x"}],"antiMITMAttackData":{"marker":1}}}`,
		`{"code":0,"data":{"authServerInfoList":[{"authType":"auth/psw","loginDomain":"x"},{"authType":"auth/psw","loginDomain":"x"}]}}`,
		strings.Repeat(" ", 1<<20) + `{"code":0,"data":{"authServerInfoList":[{"authType":"auth/psw","loginDomain":"marker"}]}}`,
	} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/marker" {
				t.Error("followed redirect")
			}
			if body == "redirect" {
				http.Redirect(w, r, "/marker", 302)
				return
			}
			fmt.Fprint(w, body)
		}))
		_, err := probe(t.Context(), srv.URL, srv.Client().Transport)
		srv.Close()
		if err == nil || strings.Contains(err.Error(), "marker") {
			t.Fatal("unsafe gateway response")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := ProbePasswordDomains(ctx, "https://offline.invalid"); !errors.Is(err, ctx.Err()) {
		t.Fatal("cancellation lost")
	}
}
