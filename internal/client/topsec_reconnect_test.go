package client

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"uneasyconnect/internal/resourceinfo"
	"uneasyconnect/internal/topsec"
)

func TestTopsecReconnect(t *testing.T) {
	fixture, err := os.ReadFile("../topsec/testdata/auth_param.txt")
	if err != nil {
		t.Fatal(err)
	}
	policy := strings.NewReplacer(`auth_protocol:"1"`, `auth_protocol:"0"`, `data_protocol:"1"`, `data_protocol:"0"`).Replace(string(fixture))
	for _, result := range []string{"success", "-40026", "-40024", "-40025", "-40039", "-40077", "-40190", "-40192", "lost-response"} {
		t.Run(result, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			defer cancel()
			var logins, tunnels, logouts, catalogs atomic.Int32
			var device atomic.Value
			drop := make(chan struct{})
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == "CONNECT" {
					conn, rw, err := w.(http.Hijacker).Hijack()
					if err != nil {
						t.Error(err)
						return
					}
					defer conn.Close()
					conn.SetDeadline(time.Now().Add(8 * time.Second))
					if f, err := topsec.ReadFrame(rw); err != nil || f.Type != 1 {
						t.Error("handshake", err)
						return
					}
					ack, _ := (topsec.Frame{Type: 2, Version: 1}).MarshalBinary()
					conn.Write(ack)
					if f, err := topsec.ReadFrame(rw); err != nil || f.Type != 7 {
						t.Error("ready", err)
						return
					}
					if tunnels.Add(1) == 1 {
						select {
						case <-drop:
						case <-ctx.Done():
						}
						return
					}
					io.Copy(io.Discard, rw)
					return
				}
				switch r.URL.Path {
				case "/vone/login/auth_param":
					fmt.Fprint(w, policy)
				case "/":
				case "/vone/login/user_pswd":
					n := logins.Add(1)
					id := r.FormValue("S_CODE")
					if n == 1 {
						device.Store(id)
					}
					if id == "" || device.Load() != id {
						t.Error("invalid device ID")
					}
					if n > 1 && result != "success" {
						if result == "lost-response" {
							conn, _, err := w.(http.Hijacker).Hijack()
							if err != nil {
								t.Error(err)
								return
							}
							conn.Close()
							return
						}
						fmt.Fprintf(w, `{"Ret":%s}`, result)
						return
					}
					fmt.Fprintf(w, `{"Ret":0,"user_param":{"topafasfasfassession_id":"sid%d","vpn_version":"ngvone","sm_priority":"SM4","compress":"off"},"net_param":{"vip_v4":"10.9.0.2","vip_mask":"255.255.255.0","acl_permit":1,"tunnel_type":0},"acl_list":[]}`, n)
				case "/vone/portal/res_list":
					if catalogs.Add(1) == 1 {
						http.Error(w, "private", http.StatusForbidden)
						return
					}
					cookie, err := r.Cookie("topafasfasfassession_id")
					if err != nil || cookie.Value != "sid2" {
						t.Error("stale resource session")
					}
					fmt.Fprint(w, `[{module:"na",name:"Site",url:"https://app.test/home?ticket=private"}]`)
				case "/vone/login/logout":
					logouts.Add(1)
					fmt.Fprint(w, `{"Ret":0}`)
				default:
					t.Errorf("unexpected request %s", r.URL.Path)
				}
			}))
			defer srv.Close()
			path := writeConfig(t, fmt.Sprintf("vpn: {protocol: topsec, server: '%s', username: demo, password: secret}\nconnection: {timeout: 2s, tls: {verify: false}}\nnetwork: {mode: socks, socks_listen: '127.0.0.1:0'}\n", srv.URL))
			var m Manager
			var items []resourceinfo.Entry
			if result == "success" {
				m.OnResources = func(profile string, entries []resourceinfo.Entry) {
					if profile != path || items != nil {
						t.Error("unexpected resource callback")
					}
					items = entries
				}
			}
			var states []bool
			var listen string
			var out strings.Builder
			err := m.Connect(ctx, path, &out, func(ready bool, addr string) {
				states = append(states, ready)
				if !ready {
					return
				}
				if len(states) == 1 {
					listen = addr
					close(drop)
					return
				}
				if addr == "" || addr != listen {
					t.Error("listener changed", listen, addr)
				}
				cancel()
			})
			want := "[true false]"
			if result == "success" {
				want = "[true false true]"
				if catalogs.Load() != 2 || len(items) != 1 || items[0].BrowserURL != "https://app.test/home" || strings.Contains(out.String(), "private") {
					t.Fatalf("portal failure must allow connection and a fresh catalog on reconnect: %v", items)
				}
			} else if catalogs.Load() != 0 {
				t.Error("queried portal without a resource observer")
			}
			if (err == nil) != (result == "success") || fmt.Sprint(states) != want || logins.Load() != 2 || logouts.Load() != tunnels.Load() {
				t.Fatalf("states=%v logins=%d tunnels=%d logouts=%d err=%v %s", states, logins.Load(), tunnels.Load(), logouts.Load(), err, out.String())
			}
		})
	}
}
