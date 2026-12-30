package auth

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"image"
	"image/png"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"uneasyconnect/internal/atrustref/client/authchallenge"
	diag "uneasyconnect/internal/diagnostic"
	"uneasyconnect/internal/protocol"
)

func TestLoginMACs(t *testing.T) {
	physical := func(i net.Interface) bool { return i.Name == "ethernet" }
	adapter := func(name string, last byte) net.Interface {
		return net.Interface{Name: name, HardwareAddr: net.HardwareAddr{2, 0, 0, 0, 0, last}}
	}
	loop := adapter("ethernet", 1)
	loop.Flags = net.FlagLoopback
	ifaces := []net.Interface{
		loop, {Name: "ethernet"}, {Name: "ethernet", HardwareAddr: make(net.HardwareAddr, 6)},
		{Name: "ethernet", HardwareAddr: net.HardwareAddr{1, 2, 3, 4, 5, 6}},
	}
	if macs := loginMACs(ifaces, physical); macs == nil || len(macs) != 0 {
		t.Fatal("missing MAC must be an empty array")
	}
	ifaces = append(ifaces, adapter("virtual", 3), adapter("virtual", 2))
	if !slices.Equal(loginMACs(ifaces, physical), []string{"02:00:00:00:00:02"}) {
		t.Fatal("expected one deterministic fallback")
	}
	ifaces = append(ifaces, adapter("ethernet", 5), adapter("ethernet", 4), adapter("ethernet", 5))
	if !slices.Equal(loginMACs(ifaces, physical), []string{"02:00:00:00:00:04", "02:00:00:00:00:05"}) {
		t.Fatal("physical addresses must be unique and sorted")
	}
}

func TestLoginEnvWireFormat(t *testing.T) {
	env := loginEnv{
		DeviceID: "demo", DeviceName: "电脑 A", DeviceOS: "Linux", DeviceOSVersion: "6.8.0",
		MAC: []string{"02:00:00:00:00:01"}, ModelName: "Example", SubOS: "Ubuntu", ClientVersion: "1.2.3",
	}
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	header, err := env.encrypt(key)
	// SHA-256 of the uppercase hex output of OpenSSL enc -aes-256-cbc
	// on the nine fields above, including the empty edrAgentId.
	const want = "ff43ccb2b6e256bf07760b9e921f6ddc5a11a71a9fc6fd437cfba40ef88c4996"
	if err != nil || fmt.Sprintf("%x", sha256.Sum256([]byte(header))) != want {
		t.Fatal("unexpected login environment encoding")
	}
	if value, err := env.encrypt(key[:16]); err == nil || value != "" {
		t.Fatal("accepted wrong key length")
	}
}

func readLoginEnv(t *testing.T, header string, key []byte) loginEnv {
	t.Helper()
	raw, err := hex.DecodeString(header)
	if err != nil || len(raw) == 0 || len(raw)%aes.BlockSize != 0 || strings.ToUpper(header) != header {
		t.Fatal("invalid login header format")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	cipher.NewCBCDecrypter(block, make([]byte, aes.BlockSize)).CryptBlocks(raw, raw)
	n := int(raw[len(raw)-1])
	if n == 0 || n > aes.BlockSize || !bytes.Equal(raw[len(raw)-n:], bytes.Repeat([]byte{byte(n)}, n)) {
		t.Fatal("invalid padding or stale login key")
	}
	var env loginEnv
	if json.Unmarshal(raw[:len(raw)-n], &env) != nil {
		t.Fatal("invalid login environment")
	}
	return env
}

func TestGetEnvPasswordCaptchaRotation(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	mod, exp := key.N.Text(16), strconv.Itoa(key.E)
	challenges := []string{"first-challenge", "new-challenge"}
	var configs [][]byte
	for _, challenge := range challenges {
		data := map[string]any{
			"pubKey": mod, "pubKeyExp": exp, "authServerInfoList": []AuthInfo{{AuthType: "auth/psw"}},
			"antiMITMAttackData": buildSPAAntiMITMForTest(t, mod, exp, 0, nil, nil, challenge),
		}
		b, err := json.Marshal(map[string]any{"code": 0, "data": data})
		if err != nil {
			t.Fatal(err)
		}
		configs = append(configs, b)
	}
	var calls, posts atomic.Int32
	headers := make(chan string, 2)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/passport/v1/")
		header := r.Header.Get("X-Sdp-Env")
		if path != "auth/psw" && header != "" {
			t.Errorf("unexpected environment on %s", path)
		}
		if r.URL.Query().Get("platform") != clientPlatform || r.UserAgent() != UserAgent {
			t.Error("inconsistent platform")
		}
		switch path {
		case "public/authConfig":
			i := int(calls.Add(1)) - 1
			if i >= len(configs) {
				t.Error("unexpected extra config")
				http.Error(w, "", 500)
				return
			}
			w.Write(configs[i])
		case "public/checkCode":
			png.Encode(w, image.NewGray(image.Rect(0, 0, 272, 192)))
		case "auth/psw":
			n := posts.Add(1)
			var body map[string]any
			if n > 2 || json.NewDecoder(r.Body).Decode(&body) != nil {
				t.Error("bad password request")
				http.Error(w, "", 500)
				return
			}
			headers <- header
			if n == 1 {
				fmt.Fprint(w, `{"code":75500000,"data":{"graphCheckCodeEnable":1}}`)
				return
			}
			if body["graphCheckCode"] == nil {
				t.Error("lost captcha response")
			}
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "test-session", Path: "/"})
			fmt.Fprint(w, `{"code":0}`)
		case "user/onlineInfo", "user/logout":
			fmt.Fprint(w, `{"code":0,"data":{"username":"test"}}`)
		default:
			t.Errorf("unexpected route %s", path)
			http.Error(w, "", 500)
		}
	}))
	defer server.Close()
	var logs strings.Builder
	ctx := diag.Start(diag.WithSink(diag.WithVersion(t.Context(), "v1.2.3"), func(line string) { logs.WriteString(line + "\n") }), "atrust")
	s := NewSessionContext(ctx, server.Listener.Addr().String(), nil)
	defer s.Close()
	s.ConfigureTLS(server.Client().Transport.(*http.Transport).TLSClientConfig, nil)
	prompts := 0
	opts := LoginOptions{DeviceID: "private-device", ChallengeHandler: authchallenge.HandlerFuncs{
		ClickCaptcha: func(authchallenge.ClickCaptchaChallenge) (authchallenge.ClickCaptchaResponse, error) {
			prompts++
			return authchallenge.ClickCaptchaResponse{Points: []authchallenge.Point{{X: 30, Y: 40}}}, nil
		},
	}}
	if _, err = s.Login(PasswordLogin{Username: "test", Password: "test"}, opts); err != nil {
		t.Fatal(err)
	}
	if err = s.Logout(ctx); err != nil {
		t.Fatal(err)
	}
	if prompts != 1 || len(headers) != 2 || calls.Load() != 2 {
		t.Fatal("expected a single captcha retry with a fresh authConfig")
	}
	if !strings.Contains(logs.String(), "atrust.password captcha_submitted=false captcha_required=true") ||
		!strings.Contains(logs.String(), "atrust.password captcha_submitted=true captcha_required=false") {
		t.Fatal("missing captcha decision or retry diagnostics")
	}
	facts := collectEndpointFacts(nil)
	name, edr := loginDeviceInfo(ctx, facts.hostname)
	for _, challenge := range challenges {
		header := <-headers
		env := readLoginEnv(t, header, sangforDerivedSignatureKey(mod, exp, challenge))
		if env.DeviceID != opts.DeviceID || env.DeviceName != name || env.ClientVersion != "1.2.3" ||
			env.DeviceOS != facts.family || env.DeviceOSVersion != facts.version || env.SubOS != facts.subOS ||
			env.ModelName != facts.brand || env.EDRAgentID != edr || env.MAC == nil {
			t.Fatal("login data disagrees with platform facts")
		}
		for _, value := range append([]string{header, opts.DeviceID, challenge, edr, name}, env.MAC...) {
			if len(value) >= 8 && strings.Contains(logs.String(), value) {
				t.Fatal("login environment leaked into diagnostics")
			}
		}
	}
}

func TestGetEnvSMSAndTrust(t *testing.T) {
	const deviceID = "demo-device"
	valid := buildSPAAntiMITMForTest(t, "mod", "exp", 0, nil, nil, "sms-challenge")
	bad := buildSPAAntiMITMForTest(t, "mod", "exp", 0, nil, nil, "sms-challenge")
	bad["mitmSig"] = "invalid"
	for _, tc := range []struct {
		name     string
		config   map[string]any
		wantFull bool
	}{
		{"pinned", valid, true},
		{"untrusted", valid, false},
		{"unsigned", bad, false},
		{"absent", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			headers := make(chan string, 2)
			var calls atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				path := strings.TrimPrefix(r.URL.Path, "/passport/v1/")
				if path != "auth/smsCheckCode" && r.Header.Get("X-Sdp-Env") != "" {
					t.Error("unexpected login header")
				}
				switch path {
				case "public/authConfig":
					data := map[string]any{}
					if calls.Add(1) == 1 && tc.config != nil {
						data["antiMITMAttackData"] = tc.config
					}
					json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": data})
					return
				case "public/sendSms", "auth/authCheck", "auth/sms":
				case "auth/smsCheckCode":
					headers <- r.Header.Get("X-Sdp-Env")
				default:
					t.Error("unexpected request")
				}
				fmt.Fprint(w, `{"code":0}`)
			}))
			defer srv.Close()
			s := newTLSTestSession(srv)
			defer s.Close()
			s.deviceID = deviceID
			switch tc.name {
			case "pinned":
				pins := protocol.Fingerprints{sha256.Sum256(srv.Certificate().Raw): {}}
				s.ConfigureTLS((protocol.Options{Fingerprints: pins}).GatewayTLSConfig(), pins)
			case "untrusted":
				s.ConfigureTLS(&tls.Config{InsecureSkipVerify: true}, nil)
			default:
				s.ConfigureTLS(srv.Client().Transport.(*http.Transport).TLSClientConfig, nil)
			}
			for round := range 2 {
				if _, _, err := s.authConfig(false, true); err != nil {
					t.Fatal(err)
				}
				if _, err := s.sendSms("13812345678", "", ""); err != nil {
					t.Fatal(err)
				}
				if _, err := s.smsCheckCodeImpl("123456", "13812345678", "", ""); err != nil {
					t.Fatal(err)
				}
				if len(headers) != 1 {
					t.Fatal("missing primary SMS submission")
				}
				header := <-headers
				if round == 0 && tc.wantFull {
					env := readLoginEnv(t, header, sangforDerivedSignatureKey("mod", "exp", "sms-challenge"))
					if env.DeviceID != deviceID || env.ClientVersion != "dev" {
						t.Error("unexpected client identity")
					}
				} else {
					raw, err := base64.StdEncoding.DecodeString(header)
					if err != nil || string(raw) != `{"deviceId":"demo-device"}` {
						t.Fatal("expected device ID only")
					}
				}
				for _, path := range []string{"auth/authCheck", "auth/sms"} {
					if err := s.passportJSON(path, nil, struct{}{}, &stepResponse{}); err != nil {
						t.Fatal(err)
					}
				}
			}
			if tc.wantFull && s.TunnelKey() == "" {
				t.Fatal("missing config discarded verified tunnel key")
			}
		})
	}
}

func TestGetEnvNeverFollowRedirect(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Path == "/passport/v1/auth/psw" {
			http.Redirect(w, r, "/unexpected", http.StatusTemporaryRedirect)
			return
		}
		fmt.Fprint(w, `{"code":0}`)
	}))
	defer srv.Close()
	s := newTLSTestSession(srv)
	defer s.Close()
	if _, err := s.primaryStep("auth/psw", map[string]any{}); err == nil || requests.Load() != 1 {
		t.Fatal("login redirected or retried")
	}
}
