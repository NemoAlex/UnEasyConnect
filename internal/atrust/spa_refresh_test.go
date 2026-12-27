package atrust

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ref "uneasyconnect/internal/atrustref/client/atrust"
	"uneasyconnect/internal/atrustref/client/atrust/auth"
	"uneasyconnect/internal/diagnostic"
	"uneasyconnect/internal/easyconnect"
)

type spaPeriodRecorder struct {
	easyconnect.Dialer
	mu      sync.Mutex
	targets []string
}

func (r *spaPeriodRecorder) KnockContext(_ context.Context, address string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.targets = append(r.targets, address)
	return nil
}

func (r *spaPeriodRecorder) take() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	targets := r.targets
	r.targets = nil
	slices.Sort(targets)
	return targets
}

func TestSPAPeriodicResourceUpdates(t *testing.T) {
	var reply atomic.Value
	var queries atomic.Int32
	var reportDisabled atomic.Bool
	portal := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/passport/v1/public/authConfig":
			fmt.Fprintf(w, `{"code":0,"data":{"isLogin":1,"udpSpa":{
				"enable":%t,"encryptedConf":"private-conf","sign":"private-signature",
				"proxyAddresses":["127.0.0.1:4441"],"periodTimeSecs":30}}}`, !reportDisabled.Load())
		case "/passport/v1/public/spaConfig":
			fmt.Fprint(w, `{"code":0,"data":{"udpSpa":{"enable":0}}}`)
		case "/controller/v1/user/clientResource":
			queries.Add(1)
			switch body := reply.Load().(string); body {
			case "forbidden":
				http.Error(w, "private-error", http.StatusForbidden)
			case "revoked":
				http.SetCookie(w, &http.Cookie{Name: "sid", Path: "/", MaxAge: -1})
				fmt.Fprint(w, `{"code":0}`)
			default:
				http.SetCookie(w, &http.Cookie{Name: "sid", Value: "fresh-sid", Path: "/"})
				fmt.Fprint(w, body)
			}
		default:
			t.Error("unexpected request", r.URL.Path)
		}
	}))
	defer portal.Close()
	var diagnostics strings.Builder
	ctx := diagnostic.Start(diagnostic.WithSink(t.Context(), func(event string) { diagnostics.WriteString(event) }), "atrust")
	roots := x509.NewCertPool()
	roots.AddCert(portal.Certificate())
	c, err := New(easyconnect.Options{Server: portal.URL, Dialer: &net.Dialer{}, RootCAs: roots, Timeout: 2 * time.Second}, "", "device")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	gateway := portal.Listener.Addr().String()
	if err := c.EnableSPA(gateway, "AbC1-xyZ2-XpQr"); err != nil {
		t.Fatal(err)
	}
	rec := &spaPeriodRecorder{Dialer: c.d.spa}
	c.d.spa = rec
	c.session = c.newSession(ctx)
	c.session.Restore(c.device, "test", nil)
	c.core = ref.NewClient(ref.ClientOptions{})
	if err := c.restartSPAKnocks(ctx); err != nil {
		t.Fatal(err)
	}
	if got := rec.take(); !slices.Equal(got, []string{gateway}) {
		t.Fatal("missing first gateway knock", got)
	}

	check := func(body string, wantErr error, nodes ...string) {
		t.Helper()
		reply.Store(body)
		tick := c.SPATicks()
		if err := c.KeepAlive(ctx); !errors.Is(err, wantErr) {
			t.Fatal(err)
		}
		// Simulate an already due tick. The old tick is ignored if the
		// refresh already sent a round for a replacement configuration.
		c.KnockSPA(ctx, tick)
		if wantErr == nil {
			nodes = append(nodes, gateway)
		}
		slices.Sort(nodes)
		if got := rec.take(); !slices.Equal(got, nodes) {
			t.Fatalf("knocks %v want %v", got, nodes)
		}
	}

	const first = "127.0.0.1:441"
	const next = "127.0.0.1:1441"
	snapshot := func(groups string) string {
		return fmt.Sprintf(`{"code":0,"data":{"appList":{"code":0,"data":{"config":{"nodeGroupConf":{"nodeGroupList":%s}},
			"appInfo":[{"apps":[{"accessAddress":"https://127.0.0.1:2441/"}]}] }},
			"certInfo":{"certificate":"private-cert"},
			"udpSpa":{"proxyAddresses":["127.0.0.1:3441"],"periodTimeSecs":30,"encryptedConf":"private-policy","sign":"invalid"}}}`, groups)
	}
	check(snapshot(`[{"id":"a","addressInfo":[{"type":"wan","address":"{{sdpcHost}}"},{"type":"lan","address":"[::ffff:127.0.0.1]:441"}]},
		{"id":"b","addressInfo":[{"type":"lan","address":"127.0.0.1:441"},{"type":"other","address":"127.0.0.1:2441"}]}]`), nil, first)
	if c.core.SID != "fresh-sid" {
		t.Fatal("lost SID rotation")
	}
	for _, invalid := range []string{
		`{"code":0,"data":{"appList":{"code":1}}}`,
		`{"code":0,"data":{"appList":{"code":0}}}`,
		`{"code":1,"message":"private-error"}`,
		snapshot("null"), snapshot(`[{"id":"a"}]`),
		snapshot(`[{"id":"a","addressInfo":[{"type":"other","address":"127.0.0.1:1441"}]}]`),
		snapshot(`[{"id":"a","addressInfo":[{"type":"wan","address":"127.0.0.1:1441"}]},{"id":"b","addressInfo":[{"type":"other","address":"127.0.0.1:2441"}]}]`),
		snapshot(`[{"id":"a","addressInfo":[{"type":"lan","address":"127.0.0.1:1441"},{"type":"wan","address":"node:99999"}]}]`),
		snapshot(`[{"id":"a","addressInfo":[{"type":"lan","address":"169.254.169.254:441"}]}]`),
	} {
		check(invalid, nil, first)
	}
	check(snapshot(`[{"id":"a","addressInfo":[{"type":"lan","address":"127.0.0.1:1441"}]}]`), nil, next)
	check(snapshot("[]"), nil)
	if len(c.d.nodeSnapshot()) != 0 {
		t.Fatal("empty snapshot did not revoke previous nodes")
	}
	if c.spaPlan.interval != time.Minute || len(c.spaPlan.proxies) != 0 {
		t.Fatal("a resource response installed a separate SPA policy")
	}
	// Resource updates still replace tunnel nodes while the independent
	// schedule is active. They cannot change its proxies or its period.
	if err := c.applyVerifiedSPAPolicy(verifiedSPAPolicy{
		session: c.session, proxyAddresses: []string{"127.0.0.1:5441"}, periodTimeSecs: 120, durationTimeSecs: 180,
	}); err != nil {
		t.Fatal(err)
	}
	tick := c.SPATicks()
	reportDisabled.Store(true)
	reply.Store(snapshot(`[{"id":"a","addressInfo":[{"type":"wan","address":"127.0.0.1:1441"}]}]`))
	if err := c.KeepAlive(ctx); err != nil || tick == nil || c.SPATicks() == tick || c.spaPlan.interval != 120*time.Second {
		t.Fatal("new node did not restart the current schedule", err)
	}
	c.KnockSPA(ctx, tick)
	want := []string{gateway, next, "127.0.0.1:5441"}
	slices.Sort(want)
	if got := rec.take(); !slices.Equal(got, want) {
		t.Fatalf("got targets %v, want %v", got, want)
	}
	// Each denial is a separate simulated session. No periodic UDP follows.
	for _, denied := range []string{"forbidden", `{"code":10000004}`, `{"code":0,"data":{"appList":{"code":75500002}}}`, "revoked"} {
		c.session.Restore(c.device, "test", nil)
		if err := c.restartSPAKnocks(ctx); err != nil {
			t.Fatal(err)
		}
		rec.take()
		check(denied, easyconnect.ErrSessionExpired)
		c.KnockSPA(ctx, tick)
		if c.SPATicks() != nil || len(rec.take()) != 0 || len(c.spaPlan.proxies) != 0 {
			t.Fatal("policy remained active after the session expired")
		}
	}
	c.Close()
	previous := queries.Load()
	if err := c.KeepAlive(ctx); err == nil || len(rec.take()) != 0 || queries.Load() != previous {
		t.Fatal("refresh after logout")
	}
	if !strings.Contains(diagnostics.String(), "policy=encrypted") || !strings.Contains(diagnostics.String(), "policy=reported_disabled") {
		t.Fatal("missing independent policy notice on refresh")
	}
	for _, secret := range []string{"fresh-sid", "private-policy", "private-cert", "private-conf", "private-signature", "private-error", "AbC1-xyZ2-XpQr"} {
		if strings.Contains(diagnostics.String(), secret) {
			t.Fatal("diagnostic leak")
		}
	}
}

func TestSPAPeriodicIgnoresTunnelDestinationsAndCancellation(t *testing.T) {
	rec := new(spaPeriodRecorder)
	c := &Client{d: &transport{spa: rec, spaGateway: "192.0.2.1:443", spaNodes: map[string]bool{
		"192.0.2.1:443": true, "192.0.2.2:441": true, "192.0.2.3:1441": true, "[2001:db8::1]:441": true,
	}, spaRouted: func(ip netip.Addr) bool { return ip == netip.MustParseAddr("192.0.2.2") }}}
	c.periodicSPA(t.Context())
	if got := rec.take(); !slices.Equal(got, []string{"192.0.2.1:443", "192.0.2.3:1441", "[2001:db8::1]:441"}) {
		t.Fatal(got)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	c.periodicSPA(ctx)
	if len(rec.take()) != 0 {
		t.Fatal("knocked after cancellation")
	}
}

func TestSPAPeriodicUDPWithoutTCP(t *testing.T) {
	// No TCP listener or tunnel probe. Both packets must come from one round
	// even when the portal and a tunnel group name the same endpoint.
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	addr := udp.LocalAddr().String()
	c, err := New(easyconnect.Options{Server: "https://" + addr, Dialer: &net.Dialer{}, Timeout: time.Second}, "", "device")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.EnableSPA(addr, "AbC1-xyZ2-XpQr"); err != nil {
		t.Fatal(err)
	}
	if err := c.d.ConfigureSPANodes(map[string]ref.NodeGroup{"g": {WAN: []string{addr}, LAN: []string{addr}}}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	c.periodicSPA(ctx)
	cancel()
	udp.SetReadDeadline(time.Now().Add(time.Second))
	for range 2 {
		if n, _, err := udp.ReadFrom(make([]byte, 2048)); err != nil || n == 0 {
			t.Fatal("missing UDP knock", err)
		}
	}
	c.periodicSPA(t.Context())
	udp.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, _, err := udp.ReadFrom(make([]byte, 2048)); err == nil {
		t.Fatal("duplicate packet within the throttle window")
	}
}

func makeSignedSPAConfigBody(t *testing.T, certRaw []byte, payload []byte) []byte {
	t.Helper()
	const (
		mod       = "private-e2e-mod"
		exp       = "private-e2e-exp"
		challenge = "private-e2e-challenge"
		chalSalt  = "OrHWuJz7gku5awmVb5w1sKTmfeCWHmzokBxmn0sn0faIcv1G10PdrbbRGKBrrZ3m"
		sigSalt   = "3uW5IEy8KwDaOMK8uw1TmNr50U3aK1Qdu8b6vopXxGstzan3AJXxVNR6piuKi5Nq"
	)
	pad := func(b []byte) []byte {
		n := aes.BlockSize - len(b)%aes.BlockSize
		out := make([]byte, len(b)+n)
		copy(out, b)
		for i := len(b); i < len(out); i++ {
			out[i] = byte(n)
		}
		return out
	}
	encrypt := func(plain []byte) string {
		material := sha256.Sum256([]byte(mod + exp + chalSalt))
		block, err := aes.NewCipher(material[:aes.BlockSize])
		if err != nil {
			t.Fatal(err)
		}
		padded := pad(plain)
		out := make([]byte, len(padded))
		cipher.NewCBCEncrypter(block, material[aes.BlockSize:]).CryptBlocks(out, padded)
		return strings.ToUpper(hex.EncodeToString(out))
	}
	sign := func(contextStr string, msg []byte) string {
		first := sha256.Sum256([]byte(mod + exp + sigSalt))
		second := sha256.Sum256([]byte(strings.ToUpper(hex.EncodeToString(first[:])) + contextStr))
		key := make([]byte, sha256.Size)
		for i := range key {
			key[i] = first[i] ^ second[i]
		}
		mac := hmac.New(sha256.New, key)
		mac.Write(msg)
		return strings.ToUpper(hex.EncodeToString(mac.Sum(nil)))
	}
	encChallenge := encrypt([]byte(challenge))
	rsaCert := base64.StdEncoding.EncodeToString(certRaw)
	origin := fmt.Sprintf("challenge:%s&devicePubKeyExp:%s&devicePubKeyMod:%s&enable:1&encryptedChallenge:%s&rsaCert:%s",
		challenge, exp, mod, encChallenge, rsaCert)
	mitmSig := sign(challenge, []byte(origin))
	encConf := encrypt(payload)
	confSig := sign(string(payload), payload)
	resp, err := json.Marshal(map[string]any{
		"code": 0,
		"data": map[string]any{
			"certInfo": map[string]any{"devicePubKeyMod": mod, "devicePubKeyExp": exp},
			"antiMITMAttackData": map[string]any{
				"enable":             1,
				"devicePubKeyMod":    mod,
				"devicePubKeyExp":    exp,
				"rsaCert":            rsaCert,
				"challenge":          challenge,
				"encryptedChallenge": encChallenge,
				"mitmSig":            mitmSig,
			},
			"udpSpa": map[string]any{
				"enable":        1,
				"encryptedConf": encConf,
				"sign":          confSig,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestSPAStandalonePolicyDelivery(t *testing.T) {
	var spaConfigMu sync.Mutex
	var spaConfigStatus = http.StatusOK
	var spaConfigBody []byte
	var spaConfigCookie *http.Cookie
	var spaConfigCalls atomic.Int32
	var node *spaTestNode

	portal := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/public/manifest":
			fmt.Fprint(w, `{"code":0,"data":{"server":"aTrust"}}`)
		case "/passport/v1/public/authConfig":
			fmt.Fprint(w, `{"code":0,"data":{"isLogin":1,"csrfToken":"fresh"}}`)
		case "/controller/v1/user/clientResource":
			fmt.Fprintf(w, `{"code":0,"data":{"appList":{"code":0,"data":{
				"appInfo":[{"apps":[{"id":"app","nodeGroupId":"a","accessModel":"L3VPN","addressList":[{"host":"198.51.100.5","port":"443","protocol":"tcp"}]}]}],
				"config":{"nodeGroupConf":{"majorNodeGroup":{"id":"a"},"nodeGroupList":[
					{"id":"a","addressInfo":[{"type":"wan","address":%q}]}
				]}}}}}}`, node.address)
		case "/passport/v1/public/spaConfig":
			spaConfigCalls.Add(1)
			spaConfigMu.Lock()
			status, body, cookie := spaConfigStatus, spaConfigBody, spaConfigCookie
			spaConfigMu.Unlock()
			if cookie != nil {
				http.SetCookie(w, cookie)
			}
			w.WriteHeader(status)
			w.Write(body)
		case "/passport/v1/user/logout":
			fmt.Fprint(w, `{"code":0}`)
		default:
			t.Error("unexpected portal request", r.URL.Path)
		}
	}))
	defer portal.Close()

	node = newSPATestNode(t, portal.TLS.Certificates[0], nil)
	gateway := portal.Listener.Addr().String()
	udp, err := net.ListenPacket("udp4", gateway)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()

	setPolicy := func(status int, body []byte, cookie *http.Cookie) {
		spaConfigMu.Lock()
		spaConfigStatus, spaConfigBody, spaConfigCookie = status, body, cookie
		spaConfigMu.Unlock()
	}

	var diagnostics strings.Builder
	ctx := diagnostic.Start(diagnostic.WithSink(t.Context(), func(event string) { diagnostics.WriteString(event) }), "atrust")
	roots := x509.NewCertPool()
	roots.AddCert(portal.Certificate())

	t.Run("tunnel initial load, dynamic refresh, revocation and expiry", func(t *testing.T) {
		setPolicy(http.StatusOK, makeSignedSPAConfigBody(t, portal.Certificate().Raw, []byte(`{
			"udpSpa":{"periodTimeSecs":35,"durationTimeSecs":180},
			"proxyAddresses":["127.0.0.1:5441"]
		}`)), &http.Cookie{Name: "sid", Value: "rotated-sid-1", Path: "/"})

		c, err := New(easyconnect.Options{Server: portal.URL, Dialer: &net.Dialer{}, RootCAs: roots, Timeout: 2 * time.Second}, "", "00112233445566778899aabbccddeeff")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if err := c.EnableSPA(gateway, "AbC1-xyZ2-XpQr"); err != nil {
			t.Fatal(err)
		}
		c.session = c.newSession(ctx)
		c.session.Restore(c.device, "initial-sid", nil)
		c.login.SID = "initial-sid"
		tunnel, err := c.OpenTunnel(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tunnel.PacketConn.Close()
		if c.core.SID != "rotated-sid-1" {
			t.Fatalf("OpenTunnel lost SID rotated by spaConfig: got %q", c.core.SID)
		}
		rec := &spaPeriodRecorder{Dialer: c.d.spa}
		c.d.spa = rec
		if c.SPATicks() != nil {
			t.Fatal("opening a tunnel for a check or plan armed a timer")
		}
		if err := c.StartOnline(ctx); err != nil {
			t.Fatal(err)
		}
		tick := c.SPATicks()
		if tick == nil || c.spaPlan.interval != 35*time.Second {
			t.Fatal("online session did not install custom SPA interval")
		}
		want := []string{gateway, node.address, "127.0.0.1:5441"}
		slices.Sort(want)
		if got := rec.take(); !slices.Equal(got, want) {
			t.Fatalf("initial knock targets %v, want %v", got, want)
		}

		// A change to the targets alone restarts the timer. A routed address
		// and a bad port must not prevent the external proxy replacement.
		c.d.spaMu.Lock()
		c.d.spaRouted = netip.MustParsePrefix("10.2.0.0/16").Contains
		c.d.spaMu.Unlock()
		setPolicy(http.StatusOK, makeSignedSPAConfigBody(t, portal.Certificate().Raw, []byte(`{
			"udpSpa":{"periodTimeSecs":35,"durationTimeSecs":180},
			"proxyAddresses":["127.0.0.1:5442","10.2.0.1","bad.example:99999"]
		}`)), &http.Cookie{Name: "sid", Value: "rotated-sid-2", Path: "/"})
		if err := c.KeepAlive(ctx); err != nil {
			t.Fatal(err)
		}
		if c.core.SID != "rotated-sid-2" || c.SPATicks() == tick || c.SPATicks() == nil {
			t.Fatal("same-interval replacement lost SID or did not reset timer")
		}
		c.KnockSPA(ctx, tick)
		want = []string{gateway, node.address, "127.0.0.1:5442"}
		slices.Sort(want)
		if got := rec.take(); !slices.Equal(got, want) {
			t.Fatalf("updated knock targets %v, want %v", got, want)
		}
		tick = c.SPATicks()
		if err := c.KeepAlive(ctx); err != nil || c.SPATicks() != tick || len(rec.take()) != 0 {
			t.Fatal("identical policy restarted the timer", err)
		}

		// Interval change (35s -> 45s) immediately knocks once and rotates timer; stale tick ignored.
		setPolicy(http.StatusOK, makeSignedSPAConfigBody(t, portal.Certificate().Raw, []byte(`{
			"udpSpa":{"periodTimeSecs":45,"durationTimeSecs":180},
			"proxyAddresses":["127.0.0.1:5443"]
		}`)), nil)
		if err := c.KeepAlive(ctx); err != nil {
			t.Fatal(err)
		}
		want = []string{gateway, node.address, "127.0.0.1:5443"}
		slices.Sort(want)
		if got := rec.take(); !slices.Equal(got, want) {
			t.Fatalf("interval transition knock %v, want %v", got, want)
		}
		nextTick := c.SPATicks()
		if nextTick == nil || nextTick == tick {
			t.Fatal("interval change did not rotate timer")
		}
		c.KnockSPA(ctx, tick)
		if len(rec.take()) != 0 {
			t.Fatal("stale tick sent UDP")
		}

		// Unsigned enable=0, tampered signature, malformed proxy, and HTTP 500 preserve live policy.
		badCases := []struct {
			status int
			body   []byte
		}{
			{http.StatusOK, []byte(`{"code":0,"data":{"udpSpa":{"enable":0}}}`)},
			{http.StatusOK, []byte(`{"code":0,"data":{"antiMITMAttackData":{"enable":0,"devicePubKeyMod":"m","devicePubKeyExp":"e"},"udpSpa":{"enable":1,"encryptedConf":"00","sign":"00"}}}`)},
			{http.StatusOK, makeSignedSPAConfigBody(t, portal.Certificate().Raw, []byte(`{"udpSpa":{"periodTimeSecs":30,"durationTimeSecs":180},"proxyAddresses":["169.254.169.254:441"]}`))},
			{http.StatusInternalServerError, []byte(`internal error`)},
		}
		for _, bad := range badCases {
			setPolicy(bad.status, bad.body, nil)
			if err := c.KeepAlive(ctx); err != nil {
				t.Fatalf("non-fatal spaConfig failure broke KeepAlive: %v", err)
			}
			if c.SPATicks() != nextTick || len(rec.take()) != 0 {
				t.Fatal("invalid spaConfig replaced or stopped live timer")
			}
		}
		c.KnockSPA(ctx, nextTick)
		if got := rec.take(); !slices.Equal(got, want) {
			t.Fatalf("live policy corrupted after rejections: %v, want %v", got, want)
		}

		// Revoking proxies does not revoke a non-default period.
		setPolicy(http.StatusOK, makeSignedSPAConfigBody(t, portal.Certificate().Raw, []byte(`{
			"udpSpa":{"periodTimeSecs":45,"durationTimeSecs":180},
			"proxyAddresses":[]
		}`)), nil)
		if err := c.KeepAlive(ctx); err != nil {
			t.Fatal(err)
		}
		if c.SPATicks() == nil || c.SPATicks() == nextTick || c.spaPlan.interval != 45*time.Second {
			t.Fatal("signed revocation did not preserve the custom period")
		}
		wantBase := []string{gateway, node.address}
		slices.Sort(wantBase)
		if got := rec.take(); !slices.Equal(got, wantBase) {
			t.Fatalf("post-revocation targets %v, want %v", got, wantBase)
		}
		for _, timing := range [][2]int{{45, 240}, {60, 240}} {
			old := c.SPATicks()
			setPolicy(http.StatusOK, makeSignedSPAConfigBody(t, portal.Certificate().Raw, []byte(fmt.Sprintf(
				`{"udpSpa":{"periodTimeSecs":%d,"durationTimeSecs":%d},"proxyAddresses":[]}`, timing[0], timing[1]))), nil)
			if err := c.KeepAlive(ctx); err != nil || c.SPATicks() == nil || c.SPATicks() == old ||
				c.spaPlan.interval != time.Duration(timing[0])*time.Second || !slices.Equal(rec.take(), wantBase) {
				t.Fatal("timing-only change did not restart the base targets", timing, err)
			}
		}

		// Session invalidation on spaConfig expires tunnel and stops SPA plan.
		for _, tc := range []struct {
			name   string
			status int
			body   []byte
			cookie *http.Cookie
		}{
			{"403", http.StatusForbidden, []byte(`{"code":0}`), nil},
			{"10000004", http.StatusOK, []byte(`{"code":10000004}`), nil},
			{"expired with message", http.StatusOK, []byte(`{"code":75500002,"data":"expired"}`), nil},
			{"cookie revoked", http.StatusOK, []byte(`{"code":0,"data":{"udpSpa":{"enable":0}}}`), &http.Cookie{Name: "sid", Path: "/", MaxAge: -1}},
		} {
			c.session.Restore(c.device, "live-sid", nil)
			c.core.UpdateSession("live-sid", "")
			if err := c.applyVerifiedSPAPolicy(verifiedSPAPolicy{
				session: c.session, proxyAddresses: []string{"127.0.0.1:5449"}, periodTimeSecs: 45, durationTimeSecs: 180,
			}); err != nil {
				t.Fatal(err)
			}
			if err := c.restartSPAKnocks(ctx); err != nil {
				t.Fatal(err)
			}
			rec.take()
			activeTick := c.SPATicks()
			setPolicy(tc.status, tc.body, tc.cookie)
			if err := c.KeepAlive(ctx); !errors.Is(err, easyconnect.ErrSessionExpired) {
				t.Fatalf("%s: got %v, want ErrSessionExpired", tc.name, err)
			}
			if c.core.SessionError() == nil || c.SPATicks() != nil {
				t.Fatalf("%s: session or SPA plan remained active", tc.name)
			}
			c.KnockSPA(ctx, activeTick)
			if len(rec.take()) != 0 {
				t.Fatalf("%s: sent UDP after session expiry", tc.name)
			}
		}
	})

	t.Run("web-only session domain-bound proxies and unverified gateway isolation", func(t *testing.T) {
		setPolicy(http.StatusOK, makeSignedSPAConfigBody(t, portal.Certificate().Raw, []byte(`{
			"udpSpa":{"periodTimeSecs":1200,"durationTimeSecs":3600},
			"proxyAddresses":["127.0.0.1:5444"],
			"tpResource":[{"domain":"private-web.example"}]
		}`)), nil)
		c, err := New(easyconnect.Options{Server: portal.URL, Dialer: &net.Dialer{}, RootCAs: roots, Timeout: 2 * time.Second}, "", "00112233445566778899aabbccddeeff")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if err := c.EnableSPA(gateway, "AbC1-xyZ2-XpQr"); err != nil {
			t.Fatal(err)
		}
		rec := &spaPeriodRecorder{Dialer: c.d.spa}
		c.d.spa = rec
		c.session = c.newSession(ctx)
		c.session.Restore(c.device, "web-sid", nil)
		c.login.SID = "web-sid"
		if err := c.StartOnline(ctx); err != nil {
			t.Fatal(err)
		}
		tick := c.SPATicks()
		if tick == nil || c.spaPlan.interval != 20*time.Minute {
			t.Fatal("StartOnline did not install standalone policy")
		}
		want := []string{gateway, "127.0.0.1:5444"}
		slices.Sort(want)
		if got := rec.take(); !slices.Equal(got, want) {
			t.Fatalf("web-only domain-bound knock %v, want %v", got, want)
		}

		if err := c.StartOnline(ctx); err != nil || c.SPATicks() != tick || len(rec.take()) != 0 {
			t.Fatal("starting twice repeated the first round", err)
		}

		// Simulate sleep with a paused monotonic clock. A short sleep does
		// not reset the 20-minute schedule. Missing multiple rounds sends one.
		c.spaPlan.lastKnockUnixNano -= int64(10 * time.Minute)
		if err := c.KeepAlive(ctx); err != nil || c.SPATicks() != tick || len(rec.take()) != 0 {
			t.Fatal("short sleep restarted the SPA timer", err)
		}
		c.spaPlan.lastKnockUnixNano -= int64(time.Hour)
		if err := c.KeepAlive(ctx); err != nil || c.SPATicks() == tick || c.SPATicks() == nil {
			t.Fatal("wake did not replace the stalled timer", err)
		}
		c.KnockSPA(ctx, tick)
		if got := rec.take(); !slices.Equal(got, want) {
			t.Fatalf("wake sent %v, want one round to %v", got, want)
		}
		tick = c.SPATicks()
		if err := c.KeepAlive(ctx); err != nil || c.SPATicks() != tick || len(rec.take()) != 0 {
			t.Fatal("next heartbeat repeated the wake round", err)
		}

		// Removing TP domains keeps gateway knock only in web-only mode.
		setPolicy(http.StatusOK, makeSignedSPAConfigBody(t, portal.Certificate().Raw, []byte(`{
			"udpSpa":{"periodTimeSecs":1200,"durationTimeSecs":3600},
			"proxyAddresses":["127.0.0.1:5444"],
			"tpResource":[]
		}`)), nil)
		if err := c.KeepAlive(ctx); err != nil {
			t.Fatal(err)
		}
		c.KnockSPA(ctx, tick)
		if got := rec.take(); !slices.Equal(got, []string{gateway}) {
			t.Fatalf("unbound web-only knock %v, want gateway only", got)
		}

		// Insecure gateway skips standalone spaConfig completely.
		before := spaConfigCalls.Load()
		insecureClient, err := New(easyconnect.Options{Server: portal.URL, Dialer: &net.Dialer{}, Insecure: true, Timeout: 2 * time.Second}, "", "00112233445566778899aabbccddeeff")
		if err != nil {
			t.Fatal(err)
		}
		defer insecureClient.Close()
		if err := insecureClient.EnableSPA(gateway, "AbC1-xyZ2-XpQr"); err != nil {
			t.Fatal(err)
		}
		insecureRec := &spaPeriodRecorder{Dialer: insecureClient.d.spa}
		insecureClient.d.spa = insecureRec
		insecureClient.session = insecureClient.newSession(ctx)
		insecureClient.session.Restore(insecureClient.device, "web-sid", nil)
		insecureClient.login.SID = "web-sid"
		if err := insecureClient.StartOnline(ctx); err != nil {
			t.Fatal(err)
		}
		if err := insecureClient.KeepAlive(ctx); err != nil {
			t.Fatal(err)
		}
		if spaConfigCalls.Load() != before || insecureClient.SPATicks() == nil || insecureClient.spaPlan.interval != time.Minute || !slices.Equal(insecureRec.take(), []string{gateway}) {
			t.Fatal("unverified gateway queried or installed standalone SPA policy")
		}

		// Session invalid during StartOnline fails cleanly and cleans up spaPlan.
		setPolicy(http.StatusUnauthorized, []byte(`{"code":0}`), nil)
		expiredClient, err := New(easyconnect.Options{Server: portal.URL, Dialer: &net.Dialer{}, RootCAs: roots, Timeout: 2 * time.Second}, "", "00112233445566778899aabbccddeeff")
		if err != nil {
			t.Fatal(err)
		}
		defer expiredClient.Close()
		if err := expiredClient.EnableSPA(gateway, "AbC1-xyZ2-XpQr"); err != nil {
			t.Fatal(err)
		}
		expiredClient.session = expiredClient.newSession(ctx)
		expiredClient.session.Restore(expiredClient.device, "web-sid", nil)
		expiredClient.login.SID = "web-sid"
		if err := expiredClient.StartOnline(ctx); !errors.Is(err, auth.ErrSessionInvalid) || expiredClient.SPATicks() != nil {
			t.Fatalf("expected ErrSessionInvalid from StartOnline, got %v", err)
		}
	})

	// Ensure diagnostics redact all sensitive values.
	log := diagnostics.String()
	for _, secret := range []string{"private-e2e-", "private-web.example", "rotated-sid-", "AbC1-xyZ2-XpQr", "127.0.0.1:5441", "127.0.0.1:5444"} {
		if strings.Contains(log, secret) {
			t.Fatalf("diagnostic leaked %q in %s", secret, log)
		}
	}
	if !strings.Contains(log, "atrust.spa policy_sync=ok refresh=false") || !strings.Contains(log, "atrust.spa policy_sync=ok refresh=true") {
		t.Fatalf("missing policy_sync diagnostics: %s", log)
	}
}
