package client

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"uneasyconnect/internal/easyconnect"
)

func TestDomainTerminalPreference(t *testing.T) {
	for _, input := range []string{"2", "!2", ""} {
		remember := true
		ch := easyconnect.Challenge{Kind: "domain", Choices: []string{"a", "b"}, Required: 1, RememberDomain: &remember}
		got, err := promptSelection(ch, io.Discard, func() (string, error) { return input, nil })
		if input == "" {
			if err != context.Canceled {
				t.Fatal(err)
			}
			continue
		}
		if err != nil || got != "2" || remember != (input == "2") {
			t.Fatal(input, got, err, remember)
		}
	}
}

func TestDomainProfileWriters(t *testing.T) {
	path := writeConfig(t, "vpn: {protocol: atrust, server: 'https://vpn.example', username: demo, password: fake}\nnetwork: {mode: web}\n")
	editor, err := OpenProfile(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ATrustDomain = "office"
	var out bytes.Buffer
	lock, err := lockProfile(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg.saveLoginDomain(&out)
	lock.Close()
	if !strings.Contains(out.String(), "未能保存") {
		t.Fatal(out.String())
	}
	out.Reset()
	done := make(chan error, 1)
	editor.VPN.Username = "edited"
	go func() { done <- editor.Save(path) }()
	cfg.saveLoginDomain(&out)
	saved := <-done == nil
	final, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "已记住") == saved || saved != (final.Username == "edited") || saved == (final.ATrustDomain == "office") {
		t.Fatalf("editor saved=%t; %s", saved, out.String())
	}
}

func TestDomainUnified(t *testing.T) {
	var calls atomic.Int32
	url := unifiedDomainGateway(t, "demo", &calls, []string{"lab", "staff"})
	u := GatewaySettings{Listen: unifiedAddress(t)}
	settings := writeConfig(t, "listen: "+u.Listen+"\n")
	t.Setenv("UEC_TEST_ACCESS", "unified_socks")
	for _, test := range []string{"switch", "shared", "conflict", "mismatch", "temporary", "external-mode"} {
		t.Run(test, func(t *testing.T) {
			ctx, stop := context.WithTimeout(t.Context(), 12*time.Second)
			defer stop()
			user := "demo"
			if test == "mismatch" {
				user = "other"
			}
			mode := "unified_socks"
			if test == "external-mode" {
				mode = "{env: UEC_TEST_ACCESS}"
			}
			path := writeConfig(t, fmt.Sprintf("vpn: {protocol: atrust, server: '%s', username: %s, password: fake}\nconnection: {reconnect: false, tls: {verify: false}}\nnetwork: {mode: %s, unified_id: office}\n", url, user, mode))
			var domains *DomainState
			prompts := 0
			m := Manager{GatewaySettingsPath: settings, OnDomains: func(_ string, d *DomainState) { domains = d }, ChallengeUI: challengePromptFunc(func(ch easyconnect.Challenge) (string, error) {
				prompts++
				if ch.RememberDomain == nil || !*ch.RememberDomain || prompts != 1 {
					t.Fatal("unexpected prompt")
				}
				*ch.RememberDomain = test != "temporary"
				return "1", nil
			})}
			if test == "shared" || test == "conflict" {
				id := "another"
				if test == "conflict" {
					id = "office"
				}
				peer := testSession(t, &m, "peer")
				if err := peer.joinUnified(&Config{connectionState: connectionState{Username: user, ATrustDomain: "staff", unified: &u}, Protocol: "atrust", Server: url, unifiedID: id}); err != nil {
					t.Fatal(err)
				}
			}
			var change *DomainSwitch
			connect := func() error {
				run, cancel := context.WithCancel(ctx)
				defer cancel()
				return m.ObserveDomain(run, path, io.Discard, func(event ConnectionEvent) {
					if event.Path != path || event.Mode != "unified_socks" || event.Protocol != "atrust" || event.Listen != u.Listen {
						t.Fatal("incorrect access event", event)
					}
					if !event.Ready {
						return
					}
					defer cancel()
					if domains == nil {
						t.Fatal("no domains")
					}
					if change != nil {
						if domains.Current != 1 {
							t.Fatal("wrong domain")
						}
						return
					}
					var err error
					change, err = domains.Select(1)
					if err != nil {
						t.Fatal(err)
					}
					if err = m.CheckDomainSwitch(path, change); (err != nil) != (test == "shared") {
						t.Fatal("preflight", err)
					}
				}, change)
			}
			check := func(want string) {
				t.Helper()
				saved, e := loadConfig(path)
				if e != nil || saved.ATrustDomain != want {
					t.Fatal(e, saved.ATrustDomain, want)
				}
			}
			err := connect()
			if test == "conflict" || test == "mismatch" {
				if err == nil || domains != nil {
					t.Fatal("accepted invalid identity")
				}
				check("")
				return
			}
			if err != nil || change == nil {
				t.Fatal(err)
			}
			if test == "temporary" {
				check("")
			} else {
				check("lab")
			}
			if test == "shared" {
				return
			}
			if err := connect(); err != nil || ctx.Err() != nil {
				t.Fatal(err, ctx.Err())
			}
			if test == "temporary" {
				check("")
			} else {
				check("staff")
			}
		})
	}
}

func TestDomainSourceAndDiagnostic(t *testing.T) {
	t.Setenv("UE_TEST_AUTH", "staff")
	for _, mode := range []string{"login", "apps", "probe", "routes", "check"} {
		cfg := Config{Protocol: "atrust", profilePath: "test", Mode: mode}
		if cfg.canRememberDomain() {
			t.Fatal(mode)
		}
	}
	path := writeConfig(t, "vpn: {protocol: atrust, server: 'https://vpn.example', username: demo, password: fake, atrust: {auth_domain: {env: UE_TEST_AUTH}}}\nnetwork: {mode: web}\n")
	cfg, err := loadConfig(path)
	if err != nil || cfg.fixedDomainSource() {
		t.Fatal(err)
	}
	original, _ := os.ReadFile(path)
	cfg.ATrustDomain = "other"
	cfg.saveLoginDomain(io.Discard)
	current, _ := os.ReadFile(path)
	if !bytes.Equal(original, current) {
		t.Fatal("overwrote external source")
	}
}

func TestDomainTemporaryReconnect(t *testing.T) {
	var calls atomic.Int32
	url := unifiedDomainGateway(t, "demo", &calls, []string{"lab", "staff"})
	path := writeConfig(t, fmt.Sprintf("vpn: {protocol: atrust, server: '%s', username: demo, password: fake}\nconnection: {tls: {verify: false}}\nnetwork: {mode: socks, socks_listen: '127.0.0.1:0'}\n", url))
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	prompts := 0
	m := Manager{ChallengeUI: challengePromptFunc(func(ch easyconnect.Challenge) (string, error) {
		prompts++
		*ch.RememberDomain = false
		return "2", nil
	})}
	cfg.session = testSession(t, &m, "reconnecting")
	for _, retry := range []bool{false, true} {
		ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
		ready := false
		err = runConfigured(ctx, &cfg, path, io.Discard, retry, func() { ready = true; cancel() })
		cancel()
		if err != nil || !ready || cfg.ATrustDomain != "staff" || prompts != 1 {
			t.Fatal(err, ready, prompts)
		}
	}
	saved, err := loadConfig(path)
	if err != nil || saved.ATrustDomain != "" {
		t.Fatal("temporary selection persisted", err)
	}
}
