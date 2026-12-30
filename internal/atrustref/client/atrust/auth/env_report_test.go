package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	diag "uneasyconnect/internal/diagnostic"
	"uneasyconnect/internal/easyconnect"
)

func TestClientEnvFingerprint(t *testing.T) {
	s := &Session{ctx: diag.WithVersion(t.Context(), "v1.2.3"), deviceID: "00112233445566778899aabbccddeeff"}
	facts := endpointFacts{family: "Linux", version: "6.8.0", arch: "aarch64", subOS: "Ubuntu", brand: "Example", model: "M1", hostname: "test-machine", ip: "192.0.2.1", mac: "02:aa:bb:cc:dd:ee"}
	want := map[string]any{
		"endpoint.os.family": "Linux", "endpoint.os.version": "6.8.0", "endpoint.os.arch": "aarch64", "endpoint.os.sub_os": "Ubuntu",
		"endpoint.device_brand": "Example", "endpoint.device_model": "M1", "endpoint.device.type": "M1",
		"endpoint.os.hostname": "test-machine", "endpoint.client_ips": []string{"192.0.2.1"}, "endpoint.mac_addresses": []string{"02:aa:bb:cc:dd:ee"},
	}
	strategy := &endpointStrategyData{Env: []endpointStrategyItem{{Name: "endpoint.function.check", BindID: "b1"}}}
	for key := range want {
		strategy.Env = append(strategy.Env, endpointStrategyItem{Name: key})
	}
	env := s.clientEnvFingerprint(strategy, facts)
	if env["endpoint.atrust_client.version"] != "1.2.3" || env["endpoint.uem_client.version"] != "" {
		t.Error("incorrect application or UEM version")
	}
	missing := s.clientEnvFingerprint(strategy, endpointFacts{})
	for key, value := range want {
		if !reflect.DeepEqual(env[key], value) {
			t.Errorf("incorrect value or type for %s", key)
		}
		if _, ok := missing[key]; ok {
			t.Errorf("unexpected placeholder for %s", key)
		}
	}
	if env["endpoint.function.check.b1"] != false {
		t.Error("missing strategy check")
	}
}

func TestLocalEndpointFacts(t *testing.T) {
	facts := collectEndpointFacts(&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if facts.ip != "" || facts.mac != "" {
		t.Error("loopback address reported")
	}
	if host, err := os.Hostname(); err == nil && facts.hostname != host {
		t.Error("hostname mismatch")
	}
	if facts.family == "" || facts.subOS == "" {
		t.Error("missing OS family")
	}
	if hardwareValue(" To be filled by O.E.M.\n") != "" || hardwareValue("Example\n") != "Example" {
		t.Error("invalid hardware normalization")
	}
	if interfaceMAC(make(net.HardwareAddr, 6)) != "" || interfaceMAC(net.HardwareAddr{2, 1, 2, 3, 4, 5}) != "02:01:02:03:04:05" {
		t.Error("invalid MAC normalization")
	}
}

func TestReportEnvStopsOnRejection(t *testing.T) {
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
						var fields map[string]json.RawMessage
						if json.Unmarshal(body["env"], &fields) != nil || fields["endpoint.os.family"] == nil || fields["endpoint.client_ips"] != nil || fields["endpoint.mac_addresses"] != nil {
							t.Error("invalid local endpoint report")
						}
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
			if err := s.reportEnv("auth"); (err != nil) != reject {
				t.Fatal(err)
			}
			if addr := s.gatewayLocal.Load(); addr == nil || !addr.IP.IsLoopback() {
				t.Error("gateway socket not recorded")
			}
			if strategy.Load() != 1 || client.Load() != 1 || browser.Load() != 0 {
				t.Fatal(strategy.Load(), client.Load(), browser.Load())
			}
		})
	}
}

func TestStrategyRejectionStopsBeforeReport(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusOK} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var requests atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.URL.Path != "/controller/v1/public/endpointStrategy" {
					t.Error("unexpected request after denial")
				}
				w.WriteHeader(status)
				fmt.Fprint(w, `{"code":1}`)
			}))
			defer srv.Close()
			s := newTLSTestSession(srv)
			s.envTicket = "test"
			if err := s.reportEnv("test"); err == nil || requests.Load() != 1 {
				t.Fatal("ignored strategy denial")
			}
		})
	}
}

func TestEnvTransportErrorRedactsTicket(t *testing.T) {
	s := NewSession("private.invalid", nil)
	s.envTicket = "sensitive-ticket"
	s.client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodGet || r.URL.Query().Get("ticket") != s.envTicket {
			t.Fatal("unexpected request")
		}
		return nil, context.DeadlineExceeded
	})
	err := s.reportEnv("login")
	var ue *url.Error
	if !errors.Is(err, context.DeadlineExceeded) || !errors.As(err, &ue) || !strings.EqualFold(ue.Op, "GET") {
		t.Fatal("lost transport classification")
	}
	for _, secret := range []string{s.envTicket, "private.invalid", "ticket="} {
		if strings.Contains(err.Error(), secret) || strings.Contains(ue.URL, secret) {
			t.Error("strategy error exposed request details")
		}
	}
}

func TestStrategyHTTPFailureStopsLogin(t *testing.T) {
	for _, status := range []int{307, 403, 404, 405, 503} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			s := NewSession("mock.invalid", nil)
			s.envTicket = "test"
			calls := 0
			s.client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				if calls != 1 || r.URL.Path != "/controller/v1/public/endpointStrategy" {
					t.Fatal("continued login or followed a redirect")
				}
				return &http.Response{StatusCode: status, Header: http.Header{"Location": {"/other"}}, Body: http.NoBody}, nil
			})
			err := s.continueAuth(authStep{ReportEnv: true, Ticket: "test", Service: "auth/accessCheck"})
			var httpErr *easyconnect.HTTPStatusError
			if !errors.As(err, &httpErr) || httpErr.Status != status || !strings.Contains(err.Error(), "终端策略") {
				t.Fatal("lost failing stage or HTTP status", err)
			}
		})
	}
}

func TestEnvStrategyDiagnostics(t *testing.T) {
	for _, tc := range []struct{ data, state string }{
		{`{"env":[]}`, "empty"},
		{`{"env":null}`, "unspecified"},
		{`{}`, "unspecified"},
		{`{"env":[{"name":"private-check"}]}`, "present"},
	} {
		t.Run(tc.state, func(t *testing.T) {
			var logs strings.Builder
			ctx := diag.Start(diag.WithSink(t.Context(), func(line string) { logs.WriteString(line + "\n") }), "atrust")
			s := NewSessionContext(ctx, "mock.invalid", nil)
			s.envTicket = "strategy-secret"
			calls := 0
			s.client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				switch calls {
				case 1:
					return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"code":0,"data":` + tc.data + `}`))}, nil
				case 2:
					var body struct{ Env map[string]json.RawMessage }
					if r.Method != "POST" || r.URL.Path != "/controller/v1/public/reportEnv" || json.NewDecoder(r.Body).Decode(&body) != nil || body.Env["endpoint.device_id"] == nil {
						t.Fatal("expected a single desktop report")
					}
					return &http.Response{StatusCode: http.StatusForbidden, Body: http.NoBody}, nil
				default:
					t.Fatal("retried after a denied report")
					return nil, context.Canceled
				}
			})
			err := s.continueAuth(authStep{ReportEnv: true, Ticket: "login-secret", Service: "auth/accessCheck"})
			var status *easyconnect.HTTPStatusError
			if calls != 2 || !errors.As(err, &status) || status.Status != http.StatusForbidden || !strings.Contains(err.Error(), "环境上报") {
				t.Fatal("lost report rejection", err)
			}
			if !strings.Contains(logs.String(), "env="+tc.state) {
				t.Fatal("missing check-list state")
			}
			for _, secret := range []string{"private-check", "strategy-secret", "login-secret", "mock.invalid"} {
				if strings.Contains(logs.String(), secret) {
					t.Fatal("sensitive diagnostic")
				}
			}
		})
	}
}
