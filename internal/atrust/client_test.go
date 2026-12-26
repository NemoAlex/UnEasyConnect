package atrust

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"github.com/pquerna/otp/totp"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
	"uneasyconnect/internal/atrustref/client/atrust/auth"
	"uneasyconnect/internal/easyconnect"
)

func TestProbeCertificatePolicy(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"code":0,"data":{"authServerInfoList":[{"authType":"auth/psw","loginDomain":"test"}]}}`))
	}))
	defer s.Close()
	for _, trust := range []bool{false, true} {
		pool := x509.NewCertPool()
		if trust {
			pool.AddCert(s.Certificate())
		}
		c, err := New(easyconnect.Options{Server: s.URL, Dialer: &net.Dialer{}, Timeout: time.Second, RootCAs: pool}, "", "")
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.Probe(context.Background())
		c.Close()
		if trust && err != nil {
			t.Fatal(err)
		}
		if !trust && err == nil {
			t.Fatal("untrusted certificate accepted")
		}
	}
}

func TestLoginTOTP(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, secret, step string }{
		{"spa", "", `"nextService":"auth/totp"`},
		{"manual", "", `"nextService":"auth/totp"`},
		{"top", "", `"nextService":"auth/token","subtype":"totp","taskId":"t","authId":"a"`},
		{"listOnly", "", `"nextServiceList":[{"authType":"auth/token","subType":"totp"}]`},
		{"automatic", "JBSWY3DPEHPK3PXP", `"nextService":"auth/token","nextServiceList":[{"authType":"auth/token","subType":"totp"}]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/public/manifest":
					if tc.name != "spa" {
						t.Error("unexpected manifest")
					}
					fmt.Fprint(w, `{"code":0,"data":{"server":"aTrust"}}`)
				case "/passport/v1/public/authConfig":
					fmt.Fprintf(w, `{"code":0,"data":{"pubKey":"%x","pubKeyExp":"65537","authServerInfoList":[{"authType":"auth/psw","loginDomain":"test"}]}}`, key.N)
				case "/passport/v1/auth/psw":
					fmt.Fprintf(w, `{"code":0,"data":{"ticket":"ticket",%s}}`, tc.step)
				case "/controller/v1/public/reportEnv":
					fmt.Fprint(w, `{"code":0}`)
				case "/passport/v1/user/totpInfo":
					fmt.Fprint(w, `{"code":0,"data":{"authPrepareConf":{"action":"auth"}}}`)
				case "/passport/v1/auth/token":
					var body struct {
						AuthID, TaskID    string
						TOTPToken         string
						SkipSecondaryAuth string
					}
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
						t.Error(err)
					}
					if tc.name == "top" && (body.AuthID != "a" || body.TaskID != "t") {
						t.Error("missing context")
					}
					if body.SkipSecondaryAuth != "0" || (tc.secret == "" && body.TOTPToken != "012345") || (tc.secret != "" && !totp.Validate(body.TOTPToken, tc.secret)) {
						t.Error("unexpected token submission")
					}
					http.SetCookie(w, &http.Cookie{Name: "sid", Value: "verified", Path: "/"})
					fmt.Fprint(w, `{"code":0}`)
				case "/passport/v1/user/logout":
					fmt.Fprint(w, `{"code":0}`)
					return
				case "/passport/v1/user/onlineInfo":
					fmt.Fprint(w, `{"code":0,"data":{"username":"demo"}}`)
				default:
					t.Errorf("unexpected path %s", r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			pool := x509.NewCertPool()
			pool.AddCert(server.Certificate())
			c, err := New(easyconnect.Options{Server: server.URL, Dialer: &net.Dialer{}, RootCAs: pool, Timeout: time.Second, TOTPSecret: tc.secret, NonInteractive: tc.secret != "", ChallengeHandler: func(ctx context.Context, ch easyconnect.Challenge) (string, error) {
				if tc.secret != "" || ch.Kind != "totp" {
					t.Error("unexpected prompt")
				}
				return " 012345 ", nil
			}}, "test", "00112233445566778899aabbccddeeff")
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if tc.name == "spa" {
				udp, err := net.ListenPacket("udp", server.Listener.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				defer udp.Close()
				if err := c.EnableSPA(udp.LocalAddr().String(), "j7vU-uv2V-GrJu"); err != nil {
					t.Fatal(err)
				}
			}
			if err = c.Login(t.Context(), "demo", "password"); err != nil {
				t.Fatal(err)
			}
			if c.login.SID != "verified" {
				t.Fatal("missing authenticated session")
			}
		})
	}
}

func TestPasswordDomains(t *testing.T) {
	c := Client{opts: easyconnect.Options{NonInteractive: true}}
	infos := []auth.AuthInfo{{AuthType: "auth/cas"}, {AuthType: "auth/psw", LoginDomain: "a"}, {AuthType: "auth/psw", LoginDomain: "a"}, {AuthType: "auth/psw", LoginDomain: "b"}}
	if _, err := c.chooseDomain(t.Context(), infos[:1]); err == nil {
		t.Fatal("missing password domain")
	}
	if got, err := c.chooseDomain(t.Context(), infos[:3]); err != nil || got.domain != "a" {
		t.Fatal("single distinct domain", err)
	}
	if _, err := c.chooseDomain(t.Context(), infos); err == nil {
		t.Fatal("selected silently")
	}
	c.opts.NonInteractive = false
	c.opts.ChallengeHandler = func(context.Context, easyconnect.Challenge) (string, error) { return "0", nil }
	if _, err := c.chooseDomain(t.Context(), infos); err == nil {
		t.Fatal("accepted invalid index")
	}
}

func TestKeepAliveSessionExpired(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"code":0,"data":{"isLogin":0}}`)
	}))
	defer srv.Close()
	c, err := New(easyconnect.Options{Server: srv.URL, Dialer: &net.Dialer{}, Timeout: time.Second, Insecure: true}, "test", "00112233445566778899aabbccddeeff")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.session = c.newSession(t.Context())
	if err := c.KeepAlive(t.Context()); err != easyconnect.ErrSessionExpired {
		t.Fatal(err)
	}
}

func TestStaticHosts(t *testing.T) {
	ip := net.ParseIP("10.0.0.1")
	got := staticHosts(map[string][]net.IP{
		"Intranet.Example.": {ip, ip, net.ParseIP("10.0.0.2"), net.ParseIP("127.0.0.1"), net.ParseIP("::1"), nil},
		"*.example":         {ip}, "10.0.0.3": {ip}, "bad name": {ip},
	})
	if len(got) != 1 || fmt.Sprint(got["intranet.example"]) != "[10.0.0.1 10.0.0.2]" {
		t.Fatal(got)
	}
}

func TestSessionRotationAndLogout(t *testing.T) {
	var count atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/controller/v1/user/clientResource":
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "rotated", Path: "/"})
			fmt.Fprint(w, `{"code":0,"data":{}}`)
		case "/public/manifest":
			http.Error(w, "stop before opening a tunnel", 503)
		case "/passport/v1/user/logout":
			count.Add(1)
			cookie, err := r.Cookie("sid")
			if err != nil || cookie.Value != "rotated" || r.Method != "POST" {
				t.Error("logout did not use current session")
			}
			fmt.Fprint(w, `{"code":0}`)
		default:
			t.Error("unexpected path", r.URL.Path)
		}
	}))
	defer srv.Close()
	c, err := New(easyconnect.Options{Server: srv.URL, Dialer: &net.Dialer{}, Timeout: time.Second, Insecure: true}, "test", "00112233445566778899aabbccddeeff")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	c.session = c.newSession(ctx)
	c.session.Restore(c.device, "original", nil)
	c.login.SID = "original"
	if _, err = c.OpenTunnel(ctx); err == nil || c.core == nil || c.core.SID != "rotated" {
		t.Fatal("tunnel did not receive rotated session", err)
	}
	cancel()
	c.Close()
	c.Close()
	if count.Load() != 1 {
		t.Fatal("expected exactly one logout", count.Load())
	}
}

func TestTunnelFingerprintScope(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	addr := server.Listener.Addr().String()
	leaf := server.Certificate()
	actual := sha256.Sum256(leaf.Raw)
	old := sha256.Sum256([]byte("old"))
	portal := (easyconnect.Options{Fingerprints: easyconnect.Fingerprints{old: {}}}).GatewayTLSConfig()
	d := &transport{config: portal, tunnelPins: map[string]easyconnect.Fingerprints{addr: {old: {}}}}
	state := tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}
	if err := d.TunnelTLSConfig(addr).VerifyConnection(state); err == nil {
		t.Fatal("changed tunnel certificate accepted")
	}
	d.tunnelPins[addr][actual] = struct{}{}
	if err := d.TunnelTLSConfig(addr).VerifyConnection(state); err != nil {
		t.Fatal(err)
	}
	if portal.VerifyConnection(state) == nil || d.TunnelTLSConfig(addr+"0").VerifyConnection(state) == nil {
		t.Fatal("node trust leaked to portal or different port")
	}
}

type spaRouteRecorder struct {
	count   int
	targets []string
}

func (r *spaRouteRecorder) KnockContext(_ context.Context, target string) error {
	r.targets = append(r.targets, target)
	return nil
}

func (r *spaRouteRecorder) DialContext(_ context.Context, _, target string) (net.Conn, error) {
	r.count++
	r.targets = append(r.targets, target)
	return nil, context.Canceled
}

func TestSPAScopedToGateway(t *testing.T) {
	plain, protected := new(spaRouteRecorder), new(spaRouteRecorder)
	d := transport{Dialer: plain, spa: protected, spaGateway: "vpn.example:443"}
	for _, addr := range []string{"VPN.example:443", "vpn.example:444", "node.example:443"} {
		d.DialNodeContext(t.Context(), "tcp", addr, "192.0.2.1:443")
	}
	if protected.count != 1 || plain.count != 2 {
		t.Fatalf("SPA=%d plain=%d", protected.count, plain.count)
	}
}

func TestSPARejectOtherGatewayBeforeLogin(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != "GET" || r.URL.Path != "/public/manifest" {
			t.Error("unexpected authentication request")
		}
		fmt.Fprint(w, `{"code":0,"data":{"server":"another product"}}`)
	}))
	defer srv.Close()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	udp, err := net.ListenPacket("udp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	c, err := New(easyconnect.Options{Server: srv.URL, Dialer: &net.Dialer{}, RootCAs: pool, Timeout: time.Second}, "", "00112233445566778899aabbccddeeff")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	const code = "AbC1-xyZ2-XpQr"
	if err = c.EnableSPA("other.example:443", code); err == nil {
		t.Fatal("allowed unrelated address")
	}
	if err = c.EnableSPA(udp.LocalAddr().String(), code); err != nil {
		t.Fatal(err)
	}
	if err = c.Login(t.Context(), "demo", "password"); err == nil || requests.Load() != 1 {
		t.Fatalf("login proceeded or retried, requests=%d", requests.Load())
	}
	if err = c.EnableSPA(udp.LocalAddr().String(), code); err == nil {
		t.Fatal("changed the credential on an active session")
	}
}
