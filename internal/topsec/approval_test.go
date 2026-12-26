package topsec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image/png"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"uneasyconnect/internal/easyconnect"
)

func TestNGApproval(t *testing.T) {
	for _, method := range []string{"qrcode", "oauth2"} {
		t.Run(method, func(t *testing.T) {
			var requests, polls atomic.Int32
			c := primaryGateway(t, method, "", func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/vone/login/qrcode" && r.Method != "POST" {
					t.Error("expected POST")
				}
				switch r.URL.Path {
				case "/vone/login/qrcode":
					requests.Add(1)
					if r.Method != "GET" {
						t.Error("expected GET")
					}
					http.SetCookie(w, &http.Cookie{Name: "topsecqr_uid", Value: "qr-cookie", Path: "/"})
					fmt.Fprint(w, `{"Ret":0,"qrid":"qr-id"}`)
				case "/vone/login/qrcode_auth_status":
					if _, err := r.Cookie("topsecqr_uid"); err != nil {
						t.Error(err)
					}
					switch polls.Add(1) {
					case 1:
						fmt.Fprint(w, `{"Ret":-40146}`)
					case 2:
						fmt.Fprint(w, `{"Ret":-40144}`)
					default:
						fmt.Fprint(w, `{"Ret":0}`)
					}
				case "/vone/login/qrcode_get_session_id":
					if r.PostForm.Get("S_CODE") == "" {
						t.Error("missing device")
					}
					fmt.Fprint(w, loginOK)
				case "/vone/login/get_sso_random":
					requests.Add(1)
					fmt.Fprint(w, `{"ret":0,"random":"token+id"}`)
				case "/vone/login/query_sso_random_status":
					if r.URL.Query().Get("random") != "token+id" {
						t.Error("bad random")
					}
					if polls.Add(1) == 1 {
						fmt.Fprint(w, `{"ret":-40252}`)
						return
					}
					http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "final-session", Path: "/"})
					fmt.Fprint(w, `{"ret":-40253}`)
				default:
					t.Error("unexpected request", r.URL.Path)
				}
			})
			c.opts.ChallengeHandler = func(ctx context.Context, ch easyconnect.Challenge) (string, error) {
				if ch.WaitForQR == nil {
					t.Fatal("no poll")
				}
				if method == "qrcode" {
					_, err := png.Decode(bytes.NewReader(ch.Image))
					if ch.Kind != "qrcode" || err != nil || ch.LoginURL != "" {
						t.Fatal("wrong QR")
					}
				} else if ch.Kind != "topsec-sso" || ch.LoginURL != c.entry.String()+"/vone/login/sso_midjump?random=token%2Bid" {
					t.Fatal("wrong SSO URL")
				}
				if err := ch.WaitForQR(func() {}); err != nil {
					return "", err
				}
				return "确认", nil
			}
			if err := c.Login(t.Context(), "", "", nil); err != nil || c.session != "final-session" || method == "qrcode" && requests.Load() != 2 {
				t.Fatal(err, requests.Load())
			}
			if dns, err := c.AssignedDNS(); err != nil || len(dns) != 1 || dns[0].String() != "10.1.2.1" {
				t.Fatal("missing config", err)
			}
		})
	}
}

func TestNGApprovalRefused(t *testing.T) {
	for _, mode := range []string{"missing-cookie", "cancel", "expired", "conflict"} {
		t.Run(mode, func(t *testing.T) {
			c := primaryGateway(t, "oauth2", "", func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/vone/login/get_sso_random" {
					fmt.Fprint(w, `{"Ret":0,"random":"private-data"}`)
					return
				}
				if mode == "cancel" {
					t.Error("polled after cancellation")
				}
				if mode == "expired" {
					fmt.Fprint(w, `{"ret":-40254}`)
					return
				}
				if mode == "conflict" {
					for _, value := range []string{"one", "two"} {
						http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: value, Path: "/"})
					}
				}
				fmt.Fprint(w, `{"ret":-40253}`)
			})
			c.opts.ChallengeHandler = func(ctx context.Context, ch easyconnect.Challenge) (string, error) {
				if mode == "cancel" {
					return "", context.Canceled
				}
				return "确认", ch.WaitForQR(func() {})
			}
			if err := c.Login(t.Context(), "", "", nil); err == nil || c.session != "" || strings.Contains(err.Error(), "private-data") || mode == "cancel" && !errors.Is(err, context.Canceled) {
				t.Fatal("bad cancellation/status", err)
			}
		})
	}
}

func TestNGCancelDuringApproval(t *testing.T) {
	started := make(chan struct{})
	c := primaryGateway(t, "oauth2", "", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/vone/login/get_sso_random" {
			fmt.Fprint(w, `{"ret":0,"random":"unit"}`)
			return
		}
		close(started)
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
			t.Error("poll continued after cancellation")
		}
	})
	finished := make(chan struct{})
	c.opts.ChallengeHandler = func(ctx context.Context, ch easyconnect.Challenge) (string, error) {
		go func() { defer close(finished); _ = ch.WaitForQR(func() {}) }()
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Error("poll did not start")
		}
		return "", context.Canceled
	}
	if err := c.Login(t.Context(), "", "", nil); !errors.Is(err, context.Canceled) || c.session != "" {
		t.Fatal("cancelled approval accepted", err)
	}
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("poll not stopped")
	}
}
