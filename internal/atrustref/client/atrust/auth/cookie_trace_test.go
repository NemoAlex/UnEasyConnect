package auth

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	diag "uneasyconnect/internal/diagnostic"
)

func TestAuthCookieDiagnostics(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case authConfigPath:
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "private-first", Path: "/", HttpOnly: true, Secure: true})
			http.SetCookie(w, &http.Cookie{Name: "lang", Value: "private-lang", Path: "/", MaxAge: 3600})
			fmt.Fprint(w, `{"code":0,"data":{"isLogin":0,"csrfToken":"private-csrf"}}`)
		case "/passport/v1/auth/psw":
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "private-second", Path: "/"})
			http.SetCookie(w, &http.Cookie{Name: "private-name", Value: "private-value", MaxAge: 7200, Path: "/"})
			fmt.Fprint(w, `{"code":0,"data":{"env":{"need":1},"nextService":"private-service"}}`)
		case "/controller/v1/public/reportEnv":
			http.SetCookie(w, &http.Cookie{Name: "private-name", Value: "private-value", Path: "/"})
			fmt.Fprint(w, `{"code":0}`)
		case "/passport/v1/user/logout":
			if c, err := r.Cookie("sid"); err != nil || c.Value != "private-second" {
				t.Error("missing rotated session at logout")
			}
			http.SetCookie(w, &http.Cookie{Name: "sid", MaxAge: -1, Path: "/"})
			http.SetCookie(w, &http.Cookie{Name: "private-name", Expires: time.Unix(1, 0), Path: "/"})
			fmt.Fprint(w, `{"code":0}`)
		default:
			t.Error("unexpected request")
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	var logs strings.Builder
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ctx = diag.Start(diag.WithSink(ctx, func(line string) { logs.WriteString(line + "\n") }), "atrust")
	s := NewSessionContext(ctx, srv.Listener.Addr().String(), nil)
	defer s.Close()
	s.ConfigureTLS(srv.Client().Transport.(*http.Transport).TLSClientConfig, nil)
	if _, _, err := s.authConfig(false, true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.primaryStep("auth/psw", map[string]any{"graphCheckCode": "private-answer"}); err != nil {
		t.Fatal(err)
	}
	if err := s.reportEnv("private-ticket"); err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := s.Logout(t.Context()); err != nil {
		t.Fatal(err)
	}
	got := logs.String()
	if strings.Contains(got, "private") || strings.Contains(got, srv.Listener.Addr().String()) {
		t.Fatal("diagnostics exposed a private field")
	}
	for _, want := range []string{
		"atrust.cookies endpoint=public/authConfig sent=0[] set=2[sid:new:session,lang:new:3600s]",
		"atrust.config code=0 methods=0 refresh=false is_login=0",
		"atrust.cookies endpoint=auth/psw sent=2[sid,lang] set=2[sid:changed:session,other1:new:7200s]",
		"atrust.password captcha_submitted=true captcha_required=false reused=false report_env=true next=other",
		"atrust.cookies endpoint=/controller/v1/public/reportEnv sent=3[sid,lang,other1] set=1[other1:same:session]",
		"atrust.response endpoint=/controller/v1/public/reportEnv code=0",
		"atrust.cookies endpoint=user/logout sent=3[sid,lang,other1] set=2[sid:delete,other1:delete]",
		"atrust.response endpoint=user/logout code=0",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in %s", want, got)
		}
	}
}

func TestCookieTraceScope(t *testing.T) {
	var logs strings.Builder
	s := NewSession("gateway.invalid", nil)
	defer s.Close()
	req, _ := http.NewRequest("GET", "https://gateway.invalid"+authConfigPath+"?ticket=private", nil)
	resp := &http.Response{Request: req, Header: make(http.Header)}
	resp.Header.Add("Set-Cookie", "private-name=private; Path=/")
	s.traceCookies(resp)
	if len(s.cookieTrace.names) != 0 {
		t.Fatal("disabled trace collected names")
	}
	s.ctx = diag.Start(diag.WithSink(t.Context(), func(line string) { logs.WriteString(line + "\n") }), "atrust")
	logs.Reset()
	req.URL.Host = "idp.invalid"
	s.traceCookies(resp)
	req.URL.Host = s.baseHost
	req.URL.Path = "/private"
	s.traceCookies(resp)
	if logs.Len() != 0 {
		t.Fatal("unexpected trace for other host or path")
	}
	req.URL.Path = authConfigPath
	for i := 0; i < 50; i++ {
		resp.Header.Add("Set-Cookie", fmt.Sprintf("private-%d=private; Path=/", i))
	}
	s.traceCookies(resp)
	if strings.Contains(logs.String(), "private") || !strings.Contains(logs.String(), "set=51[") || len(s.cookieTrace.names) != 16 {
		t.Fatal("cookie trace must be redacted and bounded")
	}
}
