package client

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestEasyConnectLogoutOnManualDisconnectOnly(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"manual", "transport", "ssh", "diagnostic"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancelCause(t.Context())
			defer cancel(nil)
			var logouts atomic.Int32
			gateway := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/por/login_auth.csp":
					fmt.Fprintf(w, "<Auth><TwfID>start</TwfID><RSA_ENCRYPT_KEY>%x</RSA_ENCRYPT_KEY></Auth>", key.N)
				case "/por/login_psw.csp":
					fmt.Fprint(w, "<Auth><Result>1</Result><TwfID>test-session-123</TwfID></Auth>")
				case "/por/conf.csp", "/por/rclist.csp":
					switch mode {
					case "manual":
						cancel(nil)
					case "ssh":
						cancel(errSSHExited)
					}
					w.WriteHeader(http.StatusServiceUnavailable)
				case "/por/logout.csp":
					if r.Method != "POST" || r.Header.Get("Cookie") != "TWFID=test-session-123" {
						t.Error("wrong logout")
					}
					logouts.Add(1)
					fmt.Fprint(w, "<Auth><ErrorCode>1</ErrorCode></Auth>")
				default:
					t.Errorf("unexpected request %s", r.URL.Path)
				}
			}))
			defer gateway.Close()
			path := writeConfig(t, fmt.Sprintf("vpn: {protocol: easyconnect, server: '%s', username: demo, password: secret}\nconnection: {reconnect: false, tls: {verify: false}}\nnetwork: {mode: socks, socks_listen: '127.0.0.1:0'}\n", gateway.URL))
			args := []string{"-config", path}
			if mode == "diagnostic" {
				args = append([]string{"debug", "login"}, args...)
			}
			err := Run(ctx, args, io.Discard)
			if (err != nil) != (mode == "transport") || (logouts.Load() == 1) != (mode == "manual") || logouts.Load() > 1 {
				t.Fatal(logouts.Load(), err)
			}
		})
	}
}
