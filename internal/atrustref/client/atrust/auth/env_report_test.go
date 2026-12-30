package auth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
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
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	diag "uneasyconnect/internal/diagnostic"
	"uneasyconnect/internal/easyconnect"
)

func TestClientEnvFingerprint(t *testing.T) {
	s := &Session{deviceID: "00112233445566778899aabbccddeeff", macAddresses: []string{"02:00:11:22:33:44"}}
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
	var requests atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Path != "/controller/v1/public/endpointStrategy" {
			t.Error("unexpected request after denial")
		}
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `{"code":1}`)
	}))
	defer srv.Close()
	s := newTLSTestSession(srv)
	s.envTicket = "test"
	if err := s.reportEnv("test"); err == nil || requests.Load() != 1 {
		t.Fatal("ignored strategy HTTP denial")
	}
}

func TestStrategyBusinessRejectionReportsMessage(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/controller/v1/public/endpointStrategy" {
			t.Errorf("unexpected request %s", r.URL.Path)
		}
		fmt.Fprint(w, `{"code":10000000,"message":"ticket is invalid"}`)
	}))
	defer srv.Close()
	s := newTLSTestSession(srv)
	s.envTicket = "test"
	err := s.reportEnv("auth")
	if err == nil || !strings.Contains(err.Error(), "10000000") || !strings.Contains(err.Error(), "ticket is invalid") {
		t.Fatal(err)
	}
}

func TestPrepareClientEnvUsesPreLoginTicketAndReusesStrategy(t *testing.T) {
	var strategies, reports atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/controller/v1/public/endpointStrategy":
			if r.URL.Query().Get("timing") != "pre-login" || r.URL.Query().Get("ticket") != "pre-ticket" {
				t.Errorf("unexpected strategy query %s", r.URL.RawQuery)
			}
			strategies.Add(1)
			fmt.Fprint(w, `{"code":0,"data":{"env":[{"name":"endpoint.function.av","bindId":"x"}]}}`)
		case "/controller/v1/public/reportEnv":
			reports.Add(1)
			body, _ := io.ReadAll(r.Body)
			var payload struct {
				Ticket string         `json:"ticket"`
				Env    map[string]any `json:"env"`
			}
			if err := json.Unmarshal(body, &payload); err != nil {
				t.Errorf("invalid report body: %v", err)
				fmt.Fprint(w, `{"code":1}`)
				return
			}
			switch reports.Load() {
			case 1:
				if payload.Ticket != "pre-ticket" {
					t.Errorf("prelogin ticket = %q", payload.Ticket)
				}
			case 2:
				if payload.Ticket != "auth-ticket" {
					t.Errorf("post-auth ticket = %q", payload.Ticket)
				}
				if _, ok := payload.Env["endpoint.function.av.x"]; !ok {
					t.Error("post-auth report missing cached strategy item")
				}
			default:
				t.Errorf("unexpected report %d", reports.Load())
			}
			fmt.Fprint(w, `{"code":0}`)
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
		}
	}))
	defer srv.Close()
	s := newTLSTestSession(srv)
	s.deviceID = "00112233445566778899aabbccddeeff"
	s.envTicket = "pre-ticket"
	if !s.prepareClientEnv() {
		t.Fatal("prepareClientEnv did not fetch the strategy")
	}
	if s.envStrategy == nil || !s.envPrepared {
		t.Fatal("strategy not cached")
	}
	if err := s.reportEnv("auth-ticket"); err != nil {
		t.Fatal(err)
	}
	if strategies.Load() != 1 || reports.Load() != 2 {
		t.Fatal("unexpected request counts", strategies.Load(), reports.Load())
	}
}

func TestPrepareClientEnvSkipsWithoutTicket(t *testing.T) {
	calls := 0
	s := NewSession("mock.invalid", nil)
	s.client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		return nil, context.Canceled
	})
	if s.prepareClientEnv() || s.envPrepared || calls != 0 {
		t.Fatal("prepared without a ticket")
	}
}

func TestPrepareClientEnvStrategyRejectionStillReports(t *testing.T) {
	var strategies, reports atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/controller/v1/public/endpointStrategy":
			strategies.Add(1)
			fmt.Fprint(w, `{"code":10000000,"message":"ticket is invalid"}`)
		case "/controller/v1/public/reportEnv":
			reports.Add(1)
			var payload struct {
				Ticket string `json:"ticket"`
			}
			if json.NewDecoder(r.Body).Decode(&payload) != nil || payload.Ticket != "auth-ticket" {
				t.Error("wrong post-auth report")
			}
			fmt.Fprint(w, `{"code":0}`)
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
		}
	}))
	defer srv.Close()
	s := newTLSTestSession(srv)
	s.deviceID = "00112233445566778899aabbccddeeff"
	s.envTicket = "pre-ticket"
	if s.prepareClientEnv() {
		t.Fatal("rejected strategy must not refresh authConfig")
	}
	if !s.envPrepared || s.envStrategy != nil || reports.Load() != 0 {
		t.Fatal("unexpected state after rejection")
	}
	if err := s.reportEnv("auth-ticket"); err != nil {
		t.Fatal(err)
	}
	if strategies.Load() != 1 || reports.Load() != 1 {
		t.Fatal("stale pre-login ticket was retried", strategies.Load(), reports.Load())
	}
}

func TestLoginReportsClientEnvBeforePassword(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var order []string
	record := func(step string) {
		mu.Lock()
		order = append(order, step)
		mu.Unlock()
	}
	configCalls := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/passport/v1/public/authConfig":
			configCalls++
			record(fmt.Sprintf("authConfig%d", configCalls))
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "test-sid", Path: "/"})
			fmt.Fprintf(w, `{"code":0,"data":{"isLogin":0,"security":{"csrfToken":"csrf"},"authServerInfoList":[{"loginDomain":"","authId":"1","authType":"auth/psw"}],"pubKey":%q,"pubKeyExp":%q,"antiReplayRand":"rand","antiMITMAttackData":{"ticket":"pre-ticket"}}}`,
				key.PublicKey.N.Text(16), strconv.Itoa(key.PublicKey.E))
		case "/controller/v1/public/endpointStrategy":
			if r.URL.Query().Get("ticket") != "pre-ticket" {
				t.Error("wrong strategy ticket", r.URL.Query().Get("ticket"))
			}
			record("endpointStrategy")
			fmt.Fprint(w, `{"code":0,"data":{"env":[{"name":"endpoint.function.av","bindId":"x"}]}}`)
		case "/controller/v1/public/reportEnv":
			var payload struct {
				Ticket string         `json:"ticket"`
				Env    map[string]any `json:"env"`
			}
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Error(err)
			}
			switch payload.Ticket {
			case "pre-ticket":
				record("reportEnv-pre")
			case "psw-ticket":
				if _, ok := payload.Env["endpoint.function.av.x"]; !ok {
					t.Error("post-auth report missing strategy item")
				}
				record("reportEnv-post")
			default:
				t.Errorf("unexpected report ticket %q", payload.Ticket)
			}
			fmt.Fprint(w, `{"code":0}`)
		case "/passport/v1/auth/psw":
			record("psw")
			fmt.Fprint(w, `{"code":0,"data":{"nextService":"auth/authCheck","env":{"need":true},"ticket":"psw-ticket"}}`)
		case "/passport/v1/auth/authCheck":
			record("authCheck")
			fmt.Fprint(w, `{"code":0,"data":{"nextService":"","env":{"need":false}}}`)
		case "/passport/v1/user/onlineInfo":
			record("onlineInfo")
			fmt.Fprint(w, `{"code":0,"data":{"username":"student"}}`)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
	}))
	defer srv.Close()
	s := newTLSTestSession(srv)
	result, err := s.Login(PasswordLogin{Username: "student", Password: "password"}, LoginOptions{
		DeviceID: "00112233445566778899aabbccddeeff",
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Username != "student" {
		t.Fatal(result.Username)
	}
	want := []string{"authConfig1", "endpointStrategy", "reportEnv-pre", "authConfig2", "psw", "reportEnv-post", "authCheck", "onlineInfo"}
	if !reflect.DeepEqual(order, want) {
		t.Fatalf("order = %v, want %v", order, want)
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
