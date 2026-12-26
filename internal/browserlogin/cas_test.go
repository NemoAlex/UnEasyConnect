package browserlogin

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestCASRealBrowser(t *testing.T) {
	if os.Getenv("UEC_TEST_CAS_BROWSER") == "" {
		t.Skip("opt-in isolated Chromium test")
	}
	for _, tc := range []struct{ path, query string }{{casPath, "?ticket=ST-test"}, {"/vone/login/oauth2", "?code=sample&state=test"}} {
		t.Run(tc.path, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/login" {
					calls.Add(1)
					return
				}
				http.Redirect(w, r, tc.path+tc.query, 302)
			}))
			defer srv.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			key := sha256.Sum256(srv.Certificate().RawSubjectPublicKeyInfo)
			args := []string{"--ignore-certificate-errors-spki-list=" + base64.StdEncoding.EncodeToString(key[:])}
			if os.Getenv("UEC_TEST_CAS_BROWSER") != "visible" {
				args = append(args, "--headless=new")
			}
			got, err := runLoginWindow(ctx, casBrowser(), srv.URL+"/login", srv.Listener.Addr().String(), tc.path, args...)
			if err != nil || got != srv.URL+tc.path+tc.query || calls.Load() != 0 {
				t.Fatalf("unexpected navigation %q err=%v requests=%d", got, err, calls.Load())
			}
		})
	}
}

func TestCASNavigation(t *testing.T) {
	const setup = `{"id":1,"result":{"targetInfos":[{"type":"page","targetId":"tab","url":"about:blank"}]}}
{"id":2,"result":{"sessionId":"session"}}
{"id":3,"sessionId":"session","result":{"frameTree":{"frame":{"id":"main"}}}}
{"id":4,"sessionId":"session"}`
	const event = `{"sessionId":"session","method":"Fetch.requestPaused","params":{"resourceType":"Document","requestId":"req","frameId":"main","request":{"method":"GET","url":"%s"}}}`
	for _, gateway := range []string{"VPN.example:443", "vpn.example:8443", "[::1]:9933"} {
		dest := "https://" + strings.TrimSuffix(strings.ToLower(gateway), ":443") + casPath + "?ticket=ST-test"
		input := setup + "\n" + strings.Replace(fmt.Sprintf(event, dest), `"main"`, `"iframe"`, 1) + "\n" + fmt.Sprintf(event, "https://wrong.example"+casPath+"?ticket=x") + "\n" + fmt.Sprintf(event, dest) + "\n" + `{"id":8,"sessionId":"session"}` + "\n"
		var out strings.Builder
		got, err := casNavigation(&out, strings.NewReader(strings.ReplaceAll(input, "\n", "\x00")), "https://login.example/", gateway)
		if got != dest || err != nil || strings.Count(out.String(), "Fetch.continueRequest") != 1 || strings.Count(out.String(), "Fetch.failRequest") != 2 || strings.Contains(out.String(), "ST-test") {
			t.Fatal(gateway, err, out.String())
		}
	}
}
