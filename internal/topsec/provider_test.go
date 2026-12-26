package topsec

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"uneasyconnect/internal/easyconnect"
)

func TestNGProvider(t *testing.T) {
	for _, method := range []string{"qywechat", "dingtalk"} {
		t.Run(method, func(t *testing.T) {
			host := "open.work.weixin.qq.com"
			if method == "dingtalk" {
				host = "login.dingtalk.com"
			}
			extra := fmt.Sprintf(`oauth2_switch:"on",oauth2_server:"%s",oauth2_url:"https://%s/login?state=private-",`, method, host)
			c := primaryGateway(t, method, extra, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != providerPath || r.URL.Query().Get("code") != "one+use" {
					t.Error("bad callback")
				}
				if method == "dingtalk" {
					if r.Method != "POST" || !r.PostForm.Has("hash") || r.PostForm.Get("S_CODE") == "" {
						t.Error("bad code exchange")
					}
					w.Header().Set("X-sv-ret", "0")
					http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "final-session", Path: "/"})
				} else {
					if r.Method != "GET" || r.URL.Query().Get("state") != "private-eleclient" {
						t.Error("bad WeCom callback")
					}
					http.Redirect(w, r, "/success?"+sessionCookie+"=final-session", 302)
				}
			})
			p, err := c.Probe(t.Context())
			data, _ := json.Marshal(p)
			if err != nil || !p.LoginSupported || bytes.Contains(data, []byte("private-")) {
				t.Fatal("unexpected probe", err)
			}
			c.opts.ChallengeHandler = func(ctx context.Context, ch easyconnect.Challenge) (string, error) {
				if ch.Kind != "oauth2" || ch.OpenCAS == nil || !strings.HasSuffix(ch.LoginURL, "private-eleclient") {
					t.Fatal("missing browser contract")
				}
				return c.entry.String() + providerPath + "?code=one%2Buse&state=private-eleclient", nil
			}
			if err := c.Login(t.Context(), "", "", nil); err != nil || c.session != "final-session" {
				t.Fatal(err)
			}
		})
	}
}

func TestNGRejectProviderCallback(t *testing.T) {
	portal, _ := url.Parse("https://vpn.example:443")
	entry, _ := url.Parse("https://login.dingtalk.com/?state=current")
	for _, raw := range []string{"http://vpn.example", "https://user@vpn.example", "https://vpn.example:444", "https://other.example", "https://vpn.example/other", "https://vpn.example/%2e"} {
		if _, err := providerCallback(raw+providerPath+"?code=private&state=current", entry, portal); err == nil {
			t.Error("wrong origin/path accepted")
		}
	}
	for _, query := range []string{"code=private", "code=private&state=stale", "code=private&code=2&state=current", "code=private&state=current#x", "code=private&state=current&" + sessionCookie + "=test"} {
		if _, err := providerCallback("https://vpn.example"+providerPath+"?"+query, entry, portal); err == nil || strings.Contains(err.Error(), "private") {
			t.Error("unsafe callback")
		}
	}
	for _, raw := range []string{"https://example.com/?state=", "https://login.dingtalk.com.evil.example/", "http://vpn.example/", "https://user@vpn.example/"} {
		if _, err := providerEntry(raw, "dingtalk", portal); err == nil {
			t.Error("unsafe entry")
		}
	}
}

func TestNGProviderRedirectSafety(t *testing.T) {
	for _, loc := range []string{"https://other.example/?" + sessionCookie + "=secret-redirect", "/error.html?code=denied", "https://%zz/?code=secret-redirect"} {
		c := primaryGateway(t, "qywechat", `oauth2_switch:"on",oauth2_server:"qywechat",oauth2_url:"https://open.work.weixin.qq.com/login?state=private-",`, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != providerPath {
				t.Error("unexpected redirect")
			}
			w.Header().Set("Location", loc)
			w.WriteHeader(302)
		})
		c.opts.ChallengeHandler = func(ctx context.Context, ch easyconnect.Challenge) (string, error) {
			return c.entry.String() + providerPath + "?code=secret-code&state=private-eleclient", nil
		}
		if err := c.Login(t.Context(), "", "", nil); err == nil || c.session != "" || strings.Contains(err.Error(), "secret-") || strings.Contains(err.Error(), "private-") {
			t.Fatal("unexpected session or sensitive error", err)
		}
	}
}

func TestNGProviderRefusedWithLocation(t *testing.T) {
	c := primaryGateway(t, "qywechat", `oauth2_switch:"on",oauth2_server:"qywechat",oauth2_url:"https://open.work.weixin.qq.com/login?state=private-",`, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "/success?"+sessionCookie+"=final-session")
		fmt.Fprint(w, `{"Ret":-40025}`)
	})
	c.opts.ChallengeHandler = func(context.Context, easyconnect.Challenge) (string, error) {
		return c.entry.String() + providerPath + "?code=demo&state=private-eleclient", nil
	}
	var ae *AuthError
	if err := c.Login(t.Context(), "", "", nil); !errors.As(err, &ae) || ae.Code != -40025 || c.session != "" {
		t.Fatal("gateway refusal was ignored", err)
	}
}
