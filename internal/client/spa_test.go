package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"uneasyconnect/internal/easyconnect"
)

type spaPrompt func(context.Context, string, easyconnect.Challenge) (string, error)

func (f spaPrompt) PromptChallenge(ctx context.Context, path string, ch easyconnect.Challenge) (string, error) {
	return f(ctx, path, ch)
}

func TestSPAProbe(t *testing.T) {
	const code = "j7vU-uv2V-GrJu"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/public/manifest" {
			fmt.Fprint(w, `{"code":0,"data":{"server":"aTrust"}}`)
			return
		}
		if r.URL.Path != "/passport/v1/public/authConfig" || r.Method != "GET" || strings.Contains(r.URL.String(), code) {
			t.Error("unexpected probe")
		}
		fmt.Fprint(w, `{"code":0,"data":{"authServerInfoList":[{"authType":"auth/smsCheckCode","loginDomain":"mobile"}]}}`)
	}))
	defer srv.Close()
	udp, err := net.ListenPacket("udp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	for _, saved := range []string{"", code} {
		raw := fmt.Sprintf("vpn: {protocol: atrust, server: '%s', atrust: {spa_enabled: true, spa_code: '%s'}}\nnetwork: {mode: tun}\n", srv.URL, saved)
		path := writeConfig(t, raw)
		profile, err := OpenProfile(path)
		if err != nil {
			t.Fatal(err)
		}
		calls := 0
		ui := spaPrompt(func(_ context.Context, p string, ch easyconnect.Challenge) (string, error) {
			if ch.Kind != "spa-probe" || p != path || ch.Message != udp.LocalAddr().String() {
				t.Fatal("wrong challenge")
			}
			calls++
			return code, nil
		})
		probe, err := profile.PrepareGatewayProbe(path, nil, ui)
		if err != nil {
			t.Fatal(err)
		}
		_, err = probe(t.Context())
		var cert *ProbeCertificateError
		if !errors.As(err, &cert) {
			t.Fatalf("expected untrusted gateway certificate, got %v", err)
		}
		result, err := cert.Retry(t.Context())
		if err != nil || !strings.Contains(result, "手机号短信") || strings.Contains(result, code) {
			t.Fatalf("unexpected probe result: %v", err)
		}
		if saved == "" && calls != 1 || saved != "" && calls != 0 {
			t.Fatalf("prompts %d", calls)
		}
		data, err := os.ReadFile(path)
		if err != nil || string(data) != raw || profile.VPN.ATrust.SPACode != saved {
			t.Error("changed profile")
		}
		udp.SetReadDeadline(time.Now().Add(time.Second))
		n, _, err := udp.ReadFrom(make([]byte, 4096))
		if err != nil || n == 0 {
			t.Fatal("missing UDP on gateway address", err)
		}
	}
}

func TestSPASources(t *testing.T) {
	t.Setenv("UEC_TEST_SPA", "j7vU-uv2V-GrJu")
	read := func(fields string) (Config, error) {
		return runtimeConfig(t.Context(), []byte("vpn: {protocol: atrust, server: 'https://vpn.example:8443', atrust: {"+fields+"}}\nnetwork: {mode: tun}\n"), "test.yaml", "probe", "", false, nil)
	}
	cfg, err := read("spa_enabled: true, spa_code: {env: UEC_TEST_SPA}")
	if err != nil || cfg.spaCode != os.Getenv("UEC_TEST_SPA") || cfg.spaAddress != "vpn.example:8443" {
		t.Fatal("missing SPA configuration", err)
	}
	t.Setenv("UEC_TEST_SPA_ENABLED", "false")
	cfg, err = read("spa_enabled: {env: UEC_TEST_SPA_ENABLED}, spa_code: {env: UEC_MISSING_SPA_CODE}")
	if err != nil || cfg.spaAddress != "" || cfg.spaCode != "" {
		t.Fatal("external switch ignored", err)
	}
	cfg, err = read("spa_code: {env: UEC_MISSING_SPA_CODE}")
	if err != nil || cfg.spaCode != "" {
		t.Fatal("disabled SPA consulted secret", err)
	}
}
func TestSPASaveOnlyDropsDisabledLiteral(t *testing.T) {
	const code = "AbC1-xyZ2-XpQr"
	for _, tc := range []struct {
		name, fields                          string
		literal, externalCode, externalSwitch bool
	}{
		{"legacy", "login_method: password", false, false, false},
		{"disabled", "spa_enabled: false, spa_code: " + code, false, false, false},
		{"enabled", "spa_enabled: true, spa_code: " + code, true, false, false},
		{"external code", "spa_enabled: false, spa_code: {env: UEC_MISSING_SPA_CODE}", false, true, false},
		{"external switch", "spa_enabled: {env: UEC_MISSING_SPA_ENABLED}, spa_code: " + code, true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeConfig(t, "vpn: {protocol: atrust, server: 'https://vpn.example', username: demo, password: test, atrust: {"+tc.fields+"}}\nnetwork: {mode: tun}\n")
			f, err := OpenProfile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := f.Save(path); err != nil {
				t.Fatal(err)
			}
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(b), code) != tc.literal || (f.VPN.ATrust.SPACode == code) != tc.literal {
				t.Fatal("saved literal and editor state do not match the SPA switch")
			}
			reopened, err := OpenProfile(path)
			if err != nil {
				t.Fatal(err)
			}
			if reopened.Sources[spaCodeKey].Present() != tc.externalCode || reopened.Sources["vpn.atrust.spa_enabled"].Present() != tc.externalSwitch {
				t.Fatal("lost external SPA binding")
			}
			if !tc.literal && !tc.externalCode && strings.Contains(string(b), "spa_") {
				t.Fatal("unexpected SPA fields in a legacy profile")
			}
		})
	}
}

func TestSPAConfig(t *testing.T) {
	cfg, err := parseCommandConfig([]byte("vpn: {protocol: atrust, server: 'https://vpn.example', atrust: {spa_enabled: true}}\nnetwork: {mode: tun}\n"), "test.yaml", "probe", "", false)
	if err != nil || cfg.spaAddress != "vpn.example:443" {
		t.Fatal("default gateway port", err)
	}
	cfg = Config{}
	calls := 0
	ui := spaPrompt(func(context.Context, string, easyconnect.Challenge) (string, error) {
		calls++
		return "", context.Canceled
	})
	if err := cfg.prepareSPA(t.Context(), ui); err != nil || calls != 0 {
		t.Fatal("disabled SPA prompted")
	}
	cfg.spaAddress = "localhost:443"
	if err := cfg.prepareSPA(t.Context(), ui); !errors.Is(err, context.Canceled) || calls != 1 {
		t.Fatal("cancel ignored")
	}
}

func TestSPAReconnectionRefreshesFileAndStopsOnFailure(t *testing.T) {
	const profile = `vpn:
  protocol: atrust
  server: https://vpn.example:0443
  atrust:
    spa_enabled: true
    spa_code: {file: spa.json}
network: {mode: tun}
`
	path := writeConfig(t, profile)
	write := func(value string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(filepath.Dir(path), "spa.json"), []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	const first = "AbC1-xyZ2-XpQr"
	const second = "AbC1-xyZ2-XpQs"
	write(first)
	cfg, err := loadRuntime(t.Context(), path, "probe", "", false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = cfg.prepareSPA(t.Context(), nil); err != nil || cfg.spaCode != first || cfg.spaAddress != "vpn.example:443" {
		t.Fatal("initial code", err)
	}
	write(`{"loginAddress":"https://vpn.example","spaSecret":"` + second + `"}`)
	if err = cfg.prepareSPA(t.Context(), nil); err != nil || cfg.spaCode != first {
		t.Fatal("certificate retry re-read source", err)
	}
	if err = cfg.refreshSPA(t.Context()); err != nil || cfg.spaCode != second {
		t.Fatal("rotation failed", err)
	}
	if strings.Contains(cfg.maskSourceError(errors.New("failed "+second)).Error(), second) {
		t.Fatal("unmasked credential")
	}
	for _, bad := range []string{`{"loginAddress":"https://other.example","spaSecret":"` + first + `"}`, "", "invalid input"} {
		write(bad)
		err = runConfigured(t.Context(), &cfg, path, io.Discard, true, func() { t.Fatal("unexpected connection") })
		var stop *stopReconnectError
		if !errors.As(err, &stop) || retrySession(err) || cfg.spaCode != "" || cfg.resolved[spaCodeKey] != "" || strings.Contains(err.Error(), first) {
			t.Fatal("unsafe retry or stale credential")
		}
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != profile {
		t.Fatal("credential persisted")
	}
}

func TestSPAReconnectionPreservesManualAndCommandCodes(t *testing.T) {
	const code = "AbC1-xyZ2-XpQr"
	for _, src := range []ValueSource{{}, {Command: []string{"must-not-be-invoked"}}} {
		cfg := Config{spaAddress: "vpn.example:443", spaCode: code, sources: Sources{spaCodeKey: src}}
		if err := cfg.refreshSPA(t.Context()); err != nil || cfg.spaCode != code {
			t.Fatal("unexpected replay", err)
		}
	}
}
