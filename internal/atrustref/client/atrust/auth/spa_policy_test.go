package auth

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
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
	if got, origin := s.spaResponsePeer(newResponse(), http.MethodGet, authConfigPath); got != leaf || origin != "ca" {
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
		if got, _ := s.spaResponsePeer(r, http.MethodGet, authConfigPath); got != nil {
			t.Errorf("accepted %s", name)
		}
	}
	s.spaPins = easyconnect.Fingerprints{sha256.Sum256(other.Raw): {}}
	if got, origin := s.spaResponsePeer(newResponse(), http.MethodGet, authConfigPath); got != nil || origin != "pin_mismatch" {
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
			s.ConfigureTLS(tc.tls)
			s.EnableSPA("127.0.0.1", tc.pins)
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
		s.ConfigureTLS(&tls.Config{InsecureSkipVerify: true})
		s.EnableSPA("127.0.0.1", nil)
		s.Restore("device", "private-sid", nil)
		if _, err := s.ClientResource(); err != nil {
			t.Fatal(err)
		}
		if body, err := s.RefreshAppList(t.Context()); body != nil || err == nil {
			t.Fatal("insecure profile enabled dynamic SPA node refresh")
		}
	})
}
