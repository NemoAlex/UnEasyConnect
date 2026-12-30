package auth

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"uneasyconnect/internal/diagnostic"
	"uneasyconnect/internal/easyconnect"
)

func TestSPAResponseScope(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	s := &Session{baseHost: srv.Listener.Addr().String()}
	leaf := srv.Certificate()
	other := &x509.Certificate{Raw: []byte("other")}
	newResponse := func() *http.Response {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+authConfigPath+"?mod=1", nil)
		return &http.Response{Request: req, TLS: &tls.ConnectionState{
			HandshakeComplete: true, PeerCertificates: []*x509.Certificate{leaf, other},
			VerifiedChains: [][]*x509.Certificate{{leaf, other}},
		}}
	}
	if got, origin := s.gatewayResponsePeer(newResponse(), http.MethodGet, authConfigPath); got != leaf || origin != "ca" {
		t.Fatalf("CA peer lost: %s", origin)
	}
	for name, edit := range map[string]func(*http.Response){
		"wrong port":    func(r *http.Response) { r.Request.URL.Host = "127.0.0.1:1" },
		"host override": func(r *http.Response) { r.Request.Host = "other.example" },
		"wrong path":    func(r *http.Response) { r.Request.URL.Path = clientResourcePath },
		"wrong method":  func(r *http.Response) { r.Request.Method = http.MethodPost },
		"http":          func(r *http.Response) { r.Request.URL.Scheme = "http" },
		"redirect":      func(r *http.Response) { r.Request.Response = new(http.Response) },
		"no tls":        func(r *http.Response) { r.TLS = nil },
		"unfinished":    func(r *http.Response) { r.TLS.HandshakeComplete = false },
		"no peer":       func(r *http.Response) { r.TLS.PeerCertificates = nil },
		"wrong leaf":    func(r *http.Response) { r.TLS.VerifiedChains[0][0] = other },
		"no chain":      func(r *http.Response) { r.TLS.VerifiedChains = nil },
	} {
		r := newResponse()
		edit(r)
		if got, _ := s.gatewayResponsePeer(r, http.MethodGet, authConfigPath); got != nil {
			t.Errorf("accepted %s", name)
		}
	}
	s.gatewayPins = easyconnect.Fingerprints{sha256.Sum256(other.Raw): {}}
	if got, origin := s.gatewayResponsePeer(newResponse(), http.MethodGet, authConfigPath); got != nil || origin != "pin_mismatch" {
		t.Fatal("chain overrode the gateway pin or an intermediate satisfied a leaf pin")
	}
	if spaLeafClaim(leaf, antiMITMAttackData{RSACert: base64.StdEncoding.EncodeToString(other.Raw)}) != "different" {
		t.Fatal("intermediate matched as the endpoint certificate")
	}
}

func TestSPAPolicyKeyClaims(t *testing.T) {
	device := antiMITMAttackData{DevicePubKeyMod: "private-m", DevicePubKeyExp: "private-e"}
	for raw, want := range map[string]string{
		`null`:                            "anti_mitm_only",
		`{"devicePubKeyMod":"private-m"}`: "incomplete",
		`{"devicePubKeyMod":1,"devicePubKeyExp":"private-e"}`:           "invalid",
		`{"devicePubKeyMod":"private-m","devicePubKeyExp":"other"}`:     "different",
		`{"devicePubKeyMod":"other","devicePubKeyExp":"private-e"}`:     "different",
		`{"devicePubKeyMod":"private-m","devicePubKeyExp":"private-e"}`: "match",
	} {
		p := gatewayPolicyFields{CertInfo: []byte(raw), AntiMITM: device}
		if got, outer := p.keyClaims(); got != want || outer != "absent" {
			t.Errorf("got %s, want %s", got, want)
		}
	}
	p := gatewayPolicyFields{CertInfo: []byte(`{"devicePubKeyMod":"m","devicePubKeyExp":"e"}`)}
	if got, _ := p.keyClaims(); got != "cert_info_only" {
		t.Fatal("desktop-only key confused with a corroborated key")
	}
}

func TestSPAOuterKeyClaims(t *testing.T) {
	const info = `{"devicePubKeyMod":"m","devicePubKeyExp":"e"}`
	other := antiMITMAttackData{DevicePubKeyMod: "m", DevicePubKeyExp: "other"}
	for _, tc := range []struct {
		mod, exp, cert string
		mitm           antiMITMAttackData
		want           string
	}{
		{"m", "", info, other, "incomplete"},
		{"m", "e", info, other, "matches_cert_info"},
		{"m", "other", info, other, "matches_anti_mitm"},
		{"m", "e", "", antiMITMAttackData{}, "unpaired"},
		{"m", "e", `{"devicePubKeyMod":"m"}`, antiMITMAttackData{DevicePubKeyExp: "e"}, "unpaired"},
		{"m", "e", `{"devicePubKeyMod":42,"devicePubKeyMod":"m","devicePubKeyExp":"e"}`, other, "different"},
		{"M", "e", info, other, "different"},
	} {
		p := gatewayPolicyFields{PubKey: tc.mod, PubKeyExp: tc.exp, CertInfo: []byte(tc.cert), AntiMITM: tc.mitm}
		if _, got := p.keyClaims(); got != tc.want {
			t.Errorf("got %s, want %s", got, tc.want)
		}
	}
}

func TestSPAResourceModulesAreNotPolicyEnvelopes(t *testing.T) {
	var events strings.Builder
	ctx := diagnostic.Start(diagnostic.WithSink(t.Context(), func(event string) { events.WriteString(event) }), "atrust")
	s := &Session{ctx: ctx}
	for _, raw := range []string{
		`{"code":0,"data":{"sdpPolicy":{"code":0,"data":{"accessSecurity":{"spaAuth":{"enable":1}}}}}}`,
		`{"code":0,"data":{"spaSeed":{"code":0,"data":{"udpSpa":{"enable":0}}}}}`,
		`{"code":0,"data":{"appList":{"code":0,"data":{"udpSpa":{"encryptedConf":"private-conf","sign":"private-sign"}}}}}`,
		`{"code":1,"data":{"udpSpa":{"enable":0}}}`,
	} {
		s.inspectResourceSPA([]byte(raw), true, nil, "unverified")
	}
	if strings.Contains(events.String(), "source=clientResource") {
		t.Fatal("ordinary resource data or failed request classified as a controller policy")
	}
}

func TestSPAPolicyResponseTrust(t *testing.T) {
	const envelope = `{"enable":1,"encryptedConf":"private-config","sign":"private-signature"}`
	const key = `"devicePubKeyMod":"private-mod","devicePubKeyExp":"private-exp"`
	srv := httptest.NewUnstartedServer(nil)
	defer srv.Close()
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cert := base64.StdEncoding.EncodeToString(srv.Certificate().Raw)
		switch r.URL.Path {
		case authConfigPath:
			fmt.Fprintf(w, `{"code":0,"data":{"isLogin":1,"pubKey":"private-mod","pubKeyExp":"private-exp","udpSpa":%s,"certInfo":{%s},"antiMITMAttackData":{%s,"rsaCert":%q}}}`, envelope, key, key, cert)
		case clientResourcePath:
			fmt.Fprintf(w, `{"code":0,"data":{"appList":{"code":0,"data":{}},"udpSpa":%s,"certInfo":42,"antiMITMAttackData":{"sm2encCert":%q}}}`, envelope, cert)
		default:
			t.Error("unexpected extra request")
		}
	})
	srv.StartTLS()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	pins := easyconnect.Fingerprints{sha256.Sum256(srv.Certificate().Raw): {}}
	for _, tc := range []struct {
		origin string
		tls    *tls.Config
		pins   easyconnect.Fingerprints
	}{
		{"ca", &tls.Config{RootCAs: roots}, nil},
		{"pin", (easyconnect.Options{Fingerprints: pins}).GatewayTLSConfig(), pins},
		{"unverified", &tls.Config{InsecureSkipVerify: true, VerifyConnection: func(tls.ConnectionState) error { return nil }}, nil},
	} {
		t.Run(tc.origin, func(t *testing.T) {
			var events strings.Builder
			ctx := diagnostic.Start(diagnostic.WithSink(t.Context(), func(event string) { events.WriteString(event) }), "atrust")
			s := NewSessionContext(ctx, srv.Listener.Addr().String(), nil, (&net.Dialer{}).DialContext)
			defer s.Close()
			s.ConfigureTLS(tc.tls, tc.pins)
			s.EnableSPA("127.0.0.1")
			s.Restore("device", "private-sid", nil)
			if _, err := s.Refresh(ctx); err != nil {
				t.Fatal(err)
			}
			if s.pubKey != "private-mod" || s.pubKeyExp != "private-exp" {
				t.Fatal("authConfig lost its login key")
			}
			initial, initialErr := s.ClientResource()
			body, err := s.RefreshAppList(ctx)
			log := events.String()
			if !strings.Contains(log, "source=authConfig refresh=true policy=encrypted origin="+tc.origin) ||
				!strings.Contains(log, "outer_key=matches_both verification=unsupported action=ignored") ||
				strings.Contains(log, "private-") || strings.Contains(log, base64.StdEncoding.EncodeToString(srv.Certificate().Raw)) {
				t.Fatal("missing or unsafe policy diagnostics")
			}
			if tc.origin == "unverified" {
				if initialErr == nil || initial != nil || err == nil || body != nil || !strings.Contains(log, "peer_cert=unchecked") {
					t.Fatal("custom callback treated as verified gateway")
				}
			} else if initialErr != nil || len(initial) == 0 || err != nil || len(body) == 0 || !strings.Contains(log, "peer_cert=match device_key=match") ||
				!strings.Contains(log, "source=clientResource refresh=false policy=encrypted origin="+tc.origin) ||
				!strings.Contains(log, "source=clientResource refresh=true policy=encrypted origin="+tc.origin+" peer_cert=match device_key=invalid outer_key=absent") {
				t.Fatal("gateway trust or optional policy handling failed", err)
			}
		})
	}
	t.Run("gateway only", func(t *testing.T) {
		s := NewSessionContext(t.Context(), srv.Listener.Addr().String(), nil, (&net.Dialer{}).DialContext)
		defer s.Close()
		s.ConfigureTLS(&tls.Config{InsecureSkipVerify: true}, nil)
		s.EnableSPA("127.0.0.1")
		s.Restore("device", "private-sid", nil)
		if _, err := s.ClientResource(); err != nil {
			t.Fatal(err)
		}
		if body, err := s.RefreshAppList(t.Context()); body != nil || err == nil {
			t.Fatal("insecure profile enabled dynamic SPA node refresh")
		}
	})
}

func encryptSPAPolicyForTest(t *testing.T, mod, exp string, payload []byte, padMode string) (encryptedHex, signHex string) {
	t.Helper()
	material := sha256.Sum256([]byte(mod + exp + sangforChallengeSalt))
	block, err := aes.NewCipher(material[:aes.BlockSize])
	if err != nil {
		t.Fatal(err)
	}
	var padded []byte
	switch padMode {
	case "pkcs7":
		padded = pkcs7Pad(payload, aes.BlockSize)
	case "zero":
		rem := len(payload) % aes.BlockSize
		padLen := 0
		if rem != 0 {
			padLen = aes.BlockSize - rem
		}
		padded = append(append([]byte(nil), payload...), make([]byte, padLen)...)
	case "space":
		rem := len(payload) % aes.BlockSize
		padLen := aes.BlockSize - rem
		padded = append(append([]byte(nil), payload...), bytes.Repeat([]byte{' '}, padLen)...)
	default:
		t.Fatalf("unknown padMode %q", padMode)
	}
	ciphertext := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, material[aes.BlockSize:]).CryptBlocks(ciphertext, padded)
	key := sangforDerivedSignatureKey(mod, exp, string(payload))
	return strings.ToUpper(hex.EncodeToString(ciphertext)), sangforHMAC(key, payload)
}

func buildSPAAntiMITMForTest(t *testing.T, mod, exp string, enable int, rsaCert, sm2Cert []byte, challenge string) map[string]any {
	t.Helper()
	obj := map[string]any{
		"enable":          enable,
		"devicePubKeyMod": mod,
		"devicePubKeyExp": exp,
	}
	if len(rsaCert) != 0 {
		obj["rsaCert"] = base64.StdEncoding.EncodeToString(rsaCert)
	}
	if len(sm2Cert) != 0 {
		obj["sm2encCert"] = base64.StdEncoding.EncodeToString(sm2Cert)
	}
	if challenge != "" {
		material := sha256.Sum256([]byte(mod + exp + sangforChallengeSalt))
		block, err := aes.NewCipher(material[:aes.BlockSize])
		if err != nil {
			t.Fatal(err)
		}
		padded := pkcs7Pad([]byte(challenge), aes.BlockSize)
		enc := make([]byte, len(padded))
		cipher.NewCBCEncrypter(block, material[aes.BlockSize:]).CryptBlocks(enc, padded)
		obj["challenge"] = challenge
		obj["encryptedChallenge"] = strings.ToUpper(hex.EncodeToString(enc))
		raw, err := json.Marshal(obj)
		if err != nil {
			t.Fatal(err)
		}
		var data antiMITMAttackData
		if err := json.Unmarshal(raw, &data); err != nil {
			t.Fatal(err)
		}
		sig, err := sangforMITMSignature(data)
		if err != nil {
			t.Fatal(err)
		}
		obj["mitmSig"] = sig
	}
	return obj
}

func TestSPAConfigVerification(t *testing.T) {
	const (
		mod       = "private-mod-abc123"
		exp       = "private-exp-010001"
		challenge = "private-challenge-998877"
		domain    = "private-portal.example"
		proxyAddr = "198.51.100.10:1441"
	)

	var handler func(http.ResponseWriter, *http.Request)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler(w, r)
	}))
	defer srv.Close()

	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	pins := easyconnect.Fingerprints{sha256.Sum256(srv.Certificate().Raw): {}}
	otherCert := []byte("private-other-cert-der")

	newClientSession := func(t *testing.T, tlsCfg *tls.Config, pinSet easyconnect.Fingerprints, spaOn bool) (*Session, *strings.Builder) {
		t.Helper()
		var events strings.Builder
		ctx := diagnostic.Start(diagnostic.WithSink(t.Context(), func(event string) { events.WriteString(event) }), "atrust")
		s := NewSessionContext(ctx, srv.Listener.Addr().String(), nil, (&net.Dialer{}).DialContext)
		t.Cleanup(s.Close)
		s.ConfigureTLS(tlsCfg, pinSet)
		if spaOn {
			s.EnableSPA("127.0.0.1")
		}
		s.Restore("device", "private-sid", nil)
		s.csrfToken = "private-csrf"
		return s, &events
	}

	validPayload := []byte(fmt.Sprintf(`{"udpSpa":{"periodTimeSecs":45,"durationTimeSecs":180},"proxyAddresses":[%q],"tpResource":[{"domain":%q,"subAddress":["sub.example"],"tpWebAlias":["*.alias.example"]}]}`, proxyAddr, domain))
	encPKCS7, sigPKCS7 := encryptSPAPolicyForTest(t, mod, exp, validPayload, "pkcs7")

	// Find a valid JSON payload whose AES-CBC ciphertext starts with 0x0? so
	// stripping one leading zero nibble produces a valid odd-length hex string.
	var oddPayload []byte
	var oddEncHex, oddSigHex string
	for i := range 256 {
		candidate := []byte(fmt.Sprintf(`{"guid":"%d","udpSpa":{"periodTimeSecs":30,"durationTimeSecs":180},"proxyAddresses":["198.51.100.20"]}`, i))
		enc, sig := encryptSPAPolicyForTest(t, mod, exp, candidate, "zero")
		if strings.HasPrefix(enc, "0") {
			oddPayload = candidate
			oddEncHex = enc[1:]
			oddSigHex = strings.ToLower(sig)
			break
		}
	}
	if len(oddPayload) == 0 || len(oddEncHex)%2 != 1 {
		t.Fatal("failed to construct odd-length ciphertext fixture")
	}

	marshalResp := func(t *testing.T, data map[string]any) []byte {
		t.Helper()
		raw, err := json.Marshal(map[string]any{"code": 0, "data": data})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	t.Run("valid CA with anti-MITM enable=1 and desktop match", func(t *testing.T) {
		mitm := buildSPAAntiMITMForTest(t, mod, exp, 1, srv.Certificate().Raw, nil, challenge)
		body := marshalResp(t, map[string]any{
			"certInfo":           map[string]any{"devicePubKeyMod": mod, "devicePubKeyExp": exp},
			"antiMITMAttackData": mitm,
			"udpSpa":             map[string]any{"enable": 1, "encryptedConf": encPKCS7, "sign": sigPKCS7},
		})
		handler = func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet || r.URL.Path != spaConfigPath ||
				r.URL.Query().Get("needTicket") != "0" || r.URL.Query().Get("clientType") != "SDPClient" ||
				r.Header.Get("x-csrf-token") != "private-csrf" || r.Header.Get("x-sdp-rid") == "" || r.Header.Get("x-sdp-traceid") == "" {
				t.Errorf("unexpected request %s %s", r.Method, r.URL.String())
			}
			w.Write(body)
		}
		s, events := newClientSession(t, &tls.Config{RootCAs: roots}, nil, true)
		other, _ := newClientSession(t, &tls.Config{RootCAs: roots}, nil, true)
		policy, err := s.SPAConfig(t.Context(), false)
		if err != nil || policy == nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !policy.BelongsTo(s) || policy.BelongsTo(other) {
			t.Fatal("wrong session ownership")
		}
		if !slices.Equal(policy.ProxyAddresses, []string{proxyAddr}) ||
			policy.PeriodTimeSecs != 45 || policy.DurationTimeSecs != 180 ||
			len(policy.TPResources) != 1 || policy.TPResources[0].Domain != domain ||
			!slices.Equal(policy.TPResources[0].SubAddress, []string{"sub.example"}) ||
			!slices.Equal(policy.TPResources[0].TPWebAlias, []string{"*.alias.example"}) {
			t.Fatalf("unexpected policy: %+v", policy)
		}
		log := events.String()
		if !strings.Contains(log, "source=spaConfig refresh=false policy=encrypted origin=ca peer_cert=match device_key=match outer_key=absent verification=ok action=verified") {
			t.Fatalf("unexpected diagnostics: %s", log)
		}
		for _, secret := range []string{mod, exp, challenge, domain, proxyAddr, encPKCS7, sigPKCS7, "private-sid", "private-csrf", base64.StdEncoding.EncodeToString(srv.Certificate().Raw)} {
			if strings.Contains(log, secret) {
				t.Fatalf("diagnostic leaked %q", secret)
			}
		}
	})

	t.Run("valid pin with odd-hex zero-padded payload and anti_mitm_only", func(t *testing.T) {
		mitm := buildSPAAntiMITMForTest(t, mod, exp, 0, nil, nil, "")
		body := marshalResp(t, map[string]any{
			"antiMITMAttackData": mitm,
			"udpSpa":             map[string]any{"enable": 1, "encryptedConf": oddEncHex, "sign": oddSigHex},
		})
		handler = func(w http.ResponseWriter, r *http.Request) { w.Write(body) }
		s, events := newClientSession(t, (easyconnect.Options{Fingerprints: pins}).GatewayTLSConfig(), pins, true)
		policy, err := s.SPAConfig(t.Context(), true)
		if err != nil || policy == nil || !slices.Equal(policy.ProxyAddresses, []string{"198.51.100.20"}) || policy.PeriodTimeSecs != 30 {
			t.Fatalf("odd-hex/pin policy failed: policy=%+v err=%v", policy, err)
		}
		if !strings.Contains(events.String(), "source=spaConfig refresh=true policy=encrypted origin=pin peer_cert=absent device_key=anti_mitm_only outer_key=absent verification=ok action=verified") {
			t.Fatalf("unexpected diagnostics: %s", events.String())
		}
	})

	t.Run("valid SM2 cert match and space-padded exact-block revocation", func(t *testing.T) {
		// Exact multiple of 16 bytes -> PKCS#7 adds a full 16-byte block of 0x10.
		revokePayload := []byte(`{"proxyAddresses":[]}`)
		for len(revokePayload)%aes.BlockSize != 0 {
			revokePayload = append([]byte(" "), revokePayload...)
		}
		encRevoke, sigRevoke := encryptSPAPolicyForTest(t, mod, exp, revokePayload, "pkcs7")
		mitm := buildSPAAntiMITMForTest(t, mod, exp, 1, nil, srv.Certificate().Raw, challenge)
		body := marshalResp(t, map[string]any{
			"antiMITMAttackData": mitm,
			"udpSpa":             map[string]any{"enable": 1, "encryptedConf": encRevoke, "sign": sigRevoke},
		})
		handler = func(w http.ResponseWriter, r *http.Request) { w.Write(body) }
		s, _ := newClientSession(t, &tls.Config{RootCAs: roots}, nil, true)
		policy, err := s.SPAConfig(t.Context(), true)
		if err != nil || policy == nil || policy.ProxyAddresses == nil || len(policy.ProxyAddresses) != 0 {
			t.Fatalf("expected non-nil empty proxyAddresses revocation, got policy=%+v err=%v", policy, err)
		}

		// Space padding + enable=0 behind reverse proxy (peer_cert=different) still works.
		encSpace, sigSpace := encryptSPAPolicyForTest(t, mod, exp, []byte(`{"proxyAddresses":["198.51.100.30"]}`), "space")
		mitmOffload := buildSPAAntiMITMForTest(t, mod, exp, 0, otherCert, nil, challenge)
		bodyOffload := marshalResp(t, map[string]any{
			"antiMITMAttackData": mitmOffload,
			"udpSpa":             map[string]any{"enable": 1, "encryptedConf": encSpace, "sign": sigSpace},
		})
		handler = func(w http.ResponseWriter, r *http.Request) { w.Write(bodyOffload) }
		policy, err = s.SPAConfig(t.Context(), false)
		if err != nil || policy == nil || !slices.Equal(policy.ProxyAddresses, []string{"198.51.100.30"}) {
			t.Fatalf("space-padded offload policy failed: policy=%+v err=%v", policy, err)
		}
	})

	t.Run("ignored absent and unverified enable=0", func(t *testing.T) {
		s, events := newClientSession(t, &tls.Config{RootCAs: roots}, nil, true)
		for _, tc := range []struct {
			name string
			body string
			want string
		}{
			{"absent", `{"code":0,"data":{}}`, "policy=absent origin=ca peer_cert=absent device_key=absent outer_key=absent verification=absent action=ignored"},
			{"null", `{"code":0,"data":{"udpSpa":null}}`, "policy=absent origin=ca peer_cert=absent device_key=absent outer_key=absent verification=absent action=ignored"},
			{"disabled", `{"code":0,"data":{"udpSpa":{"enable":0}}}`, "policy=reported_disabled origin=ca peer_cert=absent device_key=absent outer_key=absent verification=unverified_disable action=ignored"},
			{"disabled with fields", fmt.Sprintf(`{"code":0,"data":{"udpSpa":{"enable":false,"encryptedConf":%q,"sign":%q}}}`, encPKCS7, sigPKCS7), "verification=unverified_disable action=ignored"},
		} {
			events.Reset()
			handler = func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, tc.body) }
			policy, err := s.SPAConfig(t.Context(), true)
			if err != nil || policy != nil {
				t.Errorf("%s: got policy=%+v err=%v, want nil/nil", tc.name, policy, err)
			}
			if !strings.Contains(events.String(), tc.want) {
				t.Errorf("%s: diagnostics %q missing %q", tc.name, events.String(), tc.want)
			}
		}
	})

	t.Run("rejections preserve security boundaries and redact errors", func(t *testing.T) {
		validMITM := buildSPAAntiMITMForTest(t, mod, exp, 1, srv.Certificate().Raw, nil, challenge)
		badChallengeMITM := buildSPAAntiMITMForTest(t, mod, exp, 1, srv.Certificate().Raw, nil, challenge)
		badChallengeMITM["encryptedChallenge"] = strings.Repeat("AA", 16)
		badSigMITM := buildSPAAntiMITMForTest(t, mod, exp, 1, srv.Certificate().Raw, nil, challenge)
		badSigMITM["mitmSig"] = strings.Repeat("BB", 32)
		badEnable0MITM := buildSPAAntiMITMForTest(t, mod, exp, 0, nil, nil, challenge)
		badEnable0MITM["mitmSig"] = strings.Repeat("CC", 32)
		wrongCertMITM := buildSPAAntiMITMForTest(t, mod, exp, 1, otherCert, nil, challenge)
		invalidFlagMITM := buildSPAAntiMITMForTest(t, mod, exp, 2, srv.Certificate().Raw, nil, challenge)

		missingProxyPayload := []byte(`{"udpSpa":{"periodTimeSecs":45,"durationTimeSecs":180}}`)
		encNoProxy, sigNoProxy := encryptSPAPolicyForTest(t, mod, exp, missingProxyPayload, "pkcs7")
		nonObjectPayload := []byte(`["not-an-object"]`)
		encNonObj, sigNonObj := encryptSPAPolicyForTest(t, mod, exp, nonObjectPayload, "pkcs7")

		// Corrupt last byte of ciphertext -> bad padding/decrypt failure.
		tamperedEnc := encPKCS7[:len(encPKCS7)-2] + "00"
		if tamperedEnc == encPKCS7 {
			tamperedEnc = encPKCS7[:len(encPKCS7)-2] + "FF"
		}
		badSign := strings.Repeat("0", 64)
		if badSign == sigPKCS7 {
			badSign = strings.Repeat("F", 64)
		}

		cases := []struct {
			name string
			body []byte
			want string
		}{
			{"cert mismatch under enable=1", marshalResp(t, map[string]any{"antiMITMAttackData": wrongCertMITM, "udpSpa": map[string]any{"enable": 1, "encryptedConf": encPKCS7, "sign": sigPKCS7}}), "verification=anti_mitm_failed action=rejected"},
			{"bad challenge", marshalResp(t, map[string]any{"antiMITMAttackData": badChallengeMITM, "udpSpa": map[string]any{"enable": 1, "encryptedConf": encPKCS7, "sign": sigPKCS7}}), "verification=anti_mitm_failed action=rejected"},
			{"bad mitmSig", marshalResp(t, map[string]any{"antiMITMAttackData": badSigMITM, "udpSpa": map[string]any{"enable": 1, "encryptedConf": encPKCS7, "sign": sigPKCS7}}), "verification=anti_mitm_failed action=rejected"},
			{"bad mitmSig under enable=0", marshalResp(t, map[string]any{"antiMITMAttackData": badEnable0MITM, "udpSpa": map[string]any{"enable": 1, "encryptedConf": encPKCS7, "sign": sigPKCS7}}), "verification=anti_mitm_failed action=rejected"},
			{"invalid enable flag", marshalResp(t, map[string]any{"antiMITMAttackData": invalidFlagMITM, "udpSpa": map[string]any{"enable": 1, "encryptedConf": encPKCS7, "sign": sigPKCS7}}), "verification=anti_mitm_failed action=rejected"},
			{"cert_info_only rejected", marshalResp(t, map[string]any{"certInfo": map[string]any{"devicePubKeyMod": mod, "devicePubKeyExp": exp}, "udpSpa": map[string]any{"enable": 1, "encryptedConf": encPKCS7, "sign": sigPKCS7}}), "device_key=cert_info_only outer_key=absent verification=key_error action=rejected"},
			{"conflicting certInfo rejected", marshalResp(t, map[string]any{"certInfo": map[string]any{"devicePubKeyMod": mod, "devicePubKeyExp": "other"}, "antiMITMAttackData": validMITM, "udpSpa": map[string]any{"enable": 1, "encryptedConf": encPKCS7, "sign": sigPKCS7}}), "device_key=different outer_key=absent verification=key_error action=rejected"},
			{"malformed certInfo rejected", marshalResp(t, map[string]any{"certInfo": 42, "antiMITMAttackData": validMITM, "udpSpa": map[string]any{"enable": 1, "encryptedConf": encPKCS7, "sign": sigPKCS7}}), "device_key=invalid outer_key=absent verification=key_error action=rejected"},
			{"tampered ciphertext", marshalResp(t, map[string]any{"antiMITMAttackData": validMITM, "udpSpa": map[string]any{"enable": 1, "encryptedConf": tamperedEnc, "sign": sigPKCS7}}), "verification=decrypt_failed action=rejected"},
			{"non-object decrypted", marshalResp(t, map[string]any{"antiMITMAttackData": validMITM, "udpSpa": map[string]any{"enable": 1, "encryptedConf": encNonObj, "sign": sigNonObj}}), "verification=decrypt_failed action=rejected"},
			{"bad signature", marshalResp(t, map[string]any{"antiMITMAttackData": validMITM, "udpSpa": map[string]any{"enable": 1, "encryptedConf": encPKCS7, "sign": badSign}}), "verification=bad_signature action=rejected"},
			{"missing proxyAddresses", marshalResp(t, map[string]any{"antiMITMAttackData": validMITM, "udpSpa": map[string]any{"enable": 1, "encryptedConf": encNoProxy, "sign": sigNoProxy}}), "verification=invalid_payload action=rejected"},
			{"incomplete envelope", marshalResp(t, map[string]any{"antiMITMAttackData": validMITM, "udpSpa": map[string]any{"enable": 1, "encryptedConf": encPKCS7}}), "verification=incomplete action=rejected"},
			{"invalid envelope", []byte(`{"code":0,"data":{"udpSpa":"not-json-object"}}`), "verification=invalid_envelope action=rejected"},
		}
		s, events := newClientSession(t, &tls.Config{RootCAs: roots}, nil, true)
		for _, tc := range cases {
			events.Reset()
			handler = func(w http.ResponseWriter, r *http.Request) { w.Write(tc.body) }
			policy, err := s.SPAConfig(t.Context(), true)
			if err == nil || policy != nil {
				t.Errorf("%s: expected rejection, got policy=%+v err=%v", tc.name, policy, err)
				continue
			}
			if !strings.Contains(events.String(), tc.want) {
				t.Errorf("%s: diagnostics %q missing %q", tc.name, events.String(), tc.want)
			}
			combined := events.String() + err.Error()
			for _, secret := range []string{mod, exp, challenge, domain, proxyAddr, encPKCS7, sigPKCS7} {
				if strings.Contains(combined, secret) {
					t.Errorf("%s: leaked %q", tc.name, secret)
				}
			}
		}
	})

	t.Run("untrusted TLS, pin mismatch, redirect and disabled SPA", func(t *testing.T) {
		mitm := buildSPAAntiMITMForTest(t, mod, exp, 0, nil, nil, "")
		body := marshalResp(t, map[string]any{
			"antiMITMAttackData": mitm,
			"udpSpa":             map[string]any{"enable": 1, "encryptedConf": encPKCS7, "sign": sigPKCS7},
		})
		handler = func(w http.ResponseWriter, r *http.Request) { w.Write(body) }

		// Custom VerifyConnection without verified chain or configured pins is rejected.
		sUnverified, events := newClientSession(t, &tls.Config{InsecureSkipVerify: true, VerifyConnection: func(tls.ConnectionState) error { return nil }}, nil, true)
		if policy, err := sUnverified.SPAConfig(t.Context(), false); err == nil || policy != nil || !strings.Contains(events.String(), "origin=unverified") || !strings.Contains(events.String(), "verification=untrusted action=rejected") {
			t.Fatalf("accepted unverified TLS: policy=%+v err=%v log=%s", policy, err, events.String())
		}

		// Pin mismatch rejected.
		wrongPins := easyconnect.Fingerprints{sha256.Sum256(otherCert): {}}
		sPinMismatch, events := newClientSession(t, &tls.Config{RootCAs: roots}, wrongPins, true)
		if policy, err := sPinMismatch.SPAConfig(t.Context(), false); err == nil || policy != nil || !strings.Contains(events.String(), "origin=pin_mismatch") {
			t.Fatalf("accepted pin mismatch: policy=%+v err=%v log=%s", policy, err, events.String())
		}

		// Redirect rejected (302 not followed by ConfigureTLS).
		handler = func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/other", http.StatusFound)
		}
		sCA, _ := newClientSession(t, &tls.Config{RootCAs: roots}, nil, true)
		if policy, err := sCA.SPAConfig(t.Context(), false); err == nil || policy != nil {
			t.Fatalf("accepted redirect: policy=%+v err=%v", policy, err)
		}

		// SPA disabled does not send request.
		requested := false
		handler = func(w http.ResponseWriter, r *http.Request) { requested = true; w.Write(body) }
		sDisabled, _ := newClientSession(t, &tls.Config{RootCAs: roots}, nil, false)
		if policy, err := sDisabled.SPAConfig(t.Context(), false); err == nil || policy != nil || requested {
			t.Fatalf("SPAConfig ran with SPA disabled: requested=%t err=%v", requested, err)
		}
	})

	t.Run("session expiry responses return ErrSessionInvalid", func(t *testing.T) {
		s, _ := newClientSession(t, &tls.Config{RootCAs: roots}, nil, true)
		for _, tc := range []struct {
			name   string
			status int
			body   string
		}{
			{"401", http.StatusUnauthorized, `{"code":0}`},
			{"403", http.StatusForbidden, `{"code":0}`},
			{"10000004", http.StatusOK, `{"code":10000004}`},
			{"75500002", http.StatusOK, `{"code":75500002}`},
			{"string error", http.StatusOK, `{"code":10000004,"data":"expired"}`},
			{"array error", http.StatusOK, `{"code":75500002,"data":[]}`},
		} {
			handler = func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				fmt.Fprint(w, tc.body)
			}
			if policy, err := s.SPAConfig(t.Context(), true); !errors.Is(err, ErrSessionInvalid) || policy != nil {
				t.Errorf("%s: got policy=%+v err=%v, want ErrSessionInvalid", tc.name, policy, err)
			}
		}
	})
}
