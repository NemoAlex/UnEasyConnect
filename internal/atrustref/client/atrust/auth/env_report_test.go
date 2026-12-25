package auth

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

func TestClientEnvFingerprintHasNoLocalIdentity(t *testing.T) {
	s := &Session{deviceID: "00112233445566778899aabbccddeeff", macAddresses: []string{"02:00:11:22:33:44"}}
	env := s.clientEnvFingerprint(&endpointStrategyData{Env: []endpointStrategyItem{{Name: "endpoint.function.check", BindID: "b1"}, {Name: "endpoint.os.family"}}})
	if env["endpoint.os.hostname"] != "ubuntu-00112233" || fmt.Sprint(env["endpoint.client_ips"]) != "[192.168.0.19]" {
		t.Fatal(env["endpoint.os.hostname"], env["endpoint.client_ips"])
	}
	if env["endpoint.os.family"] != "Linux" || env["endpoint.os.sub_os"] != "Linux" || env["endpoint.os.arch"] != "amd64" {
		t.Fatal("platform must match the Linux client identity", env)
	}
	if env["endpoint.function.check.b1"] != false {
		t.Fatal("missing strategy check", env)
	}
	raw, _ := json.Marshal(env)
	if host, err := os.Hostname(); err == nil && host != "" && strings.Contains(string(raw), host) {
		t.Fatal("real hostname reported")
	}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLoopback() && strings.Contains(string(raw), `"`+n.IP.String()+`"`) {
				t.Fatal("real interface address reported", n.IP)
			}
		}
	}
}

func TestReportEnvClientLayoutAndFallback(t *testing.T) {
	for _, reject := range []bool{false, true} {
		t.Run(fmt.Sprint("reject=", reject), func(t *testing.T) {
			var strategy, client, browser atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/controller/v1/public/endpointStrategy":
					if r.URL.Query().Get("ticket") != "mitm" || r.URL.Query().Get("timing") != "pre-login" || r.Header.Get("X-Request-Sig") == "" {
						t.Error("bad strategy request")
					}
					strategy.Add(1)
					fmt.Fprint(w, `{"code":0,"data":{"env":[{"name":"endpoint.function.av","bindId":"x"}]}}`)
				case "/controller/v1/public/reportEnv":
					var body map[string]json.RawMessage
					if json.NewDecoder(r.Body).Decode(&body) != nil || string(body["ticket"]) != `"auth"` {
						t.Error("bad report")
					}
					if _, nested := body["env"]; nested && strings.Contains(string(body["env"]), `"endpoint.device_id"`) {
						client.Add(1)
						if !strings.Contains(string(body["env"]), `"endpoint.function.av.x":false`) || r.Header.Get("X-Request-Sig") == "" {
							t.Error("client report missed strategy or signature")
						}
						if reject {
							fmt.Fprint(w, `{"code":1}`)
							return
						}
					} else {
						browser.Add(1)
					}
					fmt.Fprint(w, `{"code":0}`)
				default:
					t.Error(r.URL.Path)
				}
			}))
			defer srv.Close()
			s := newTLSTestSession(srv)
			s.deviceID, s.envTicket = "00112233445566778899aabbccddeeff", "mitm"
			if err := s.reportEnv("auth"); err != nil {
				t.Fatal(err)
			}
			want := int32(0)
			if reject {
				want = 1
			}
			if strategy.Load() != 1 || client.Load() != 1 || browser.Load() != want {
				t.Fatal(strategy.Load(), client.Load(), browser.Load())
			}
		})
	}
}
