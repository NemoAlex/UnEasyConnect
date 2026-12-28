package client

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

const minimalConfig = `vpn:
  protocol: easyconnect
  server: https://vpn.example.com:10443
  username: test-user
  password: 'secret#test'
network:
  mode: tun
`

func writeConfig(t *testing.T, s string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "vpn.yaml")
	if e := os.WriteFile(p, []byte(s), 0600); e != nil {
		t.Fatal(e)
	}
	return p
}
func TestNestedConfigDefaults(t *testing.T) {
	c, e := loadConfig(writeConfig(t, minimalConfig))
	if e != nil {
		t.Fatal(e)
	}
	if c.Mode != "connect" || c.Timeout != "15s" || c.Outbound != "direct" || c.Insecure || c.Routes != "auto" || c.DNS != "" {
		t.Fatalf("unexpected defaults: mode=%s timeout=%s", c.Mode, c.Timeout)
	}
}
func TestConfigRejectsInvalidInput(t *testing.T) {
	for name, s := range map[string]string{
		"legacy":               "server: https://vpn.example.com\nmode: connect\n",
		"version":              "version: 2\n" + minimalConfig,
		"duplicate":            strings.Replace(minimalConfig, "  mode: tun", "  mode: tun\n  mode: socks", 1),
		"unknown":              minimalConfig + "  socks_lisen: 127.0.0.1:1081\n",
		"null":                 strings.Replace(minimalConfig, "test-user", "null", 1),
		"bool username":        strings.Replace(minimalConfig, "test-user", "true", 1),
		"diagnostic mode":      strings.Replace(minimalConfig, "mode: tun", "mode: login", 1),
		"wrong protocol block": strings.Replace(minimalConfig, "  username:", "  topsec: {}\n  username:", 1),
		"document":             minimalConfig + "---\nnetwork: {}\n",
		"proxy missing":        minimalConfig + "connection:\n  use_proxy: true\n",
		"proxy unused":         minimalConfig + "connection:\n  proxy_url: socks5h://localhost:1080\n",
		"bool string":          minimalConfig + "connection:\n  use_proxy: 'true'\n",
		"manual routes empty":  minimalConfig + "  tun_routes:\n    mode: manual\n",
		"CIDR list required":   minimalConfig + "  tun_routes:\n    include: 10.0.0.0/8\n",
		"invalid DNS":          minimalConfig + "  dns:\n    mode: manual\n    servers: ['bad']\n",
		"socks public":         strings.Replace(minimalConfig, "mode: tun", "mode: socks\n  socks_listen: 0.0.0.0:1080", 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, e := loadConfig(writeConfig(t, s)); e == nil {
				t.Fatal("accepted invalid configuration")
			}
		})
	}
}
func TestConfigListsAndTLS(t *testing.T) {
	s := strings.Replace(minimalConfig, "  mode: tun", `  mode: tun
  tun_routes:
    mode: manual
    include: ["10.20.0.0/16", "10.30.0.1/32"]
    exclude: ["10.20.0.2"]
  dns:
    mode: manual
    servers: ["10.20.0.53"]
    domains: ["internal.example"]`, 1) + `connection:
  use_proxy: true
  proxy_url: socks5h://127.0.0.1:1080
  tls:
    verify: false
    ca: ca.pem
`
	p := writeConfig(t, s)
	c, e := loadConfig(p)
	if e != nil {
		t.Fatal(e)
	}
	if !c.Insecure || c.CA != filepath.Join(filepath.Dir(p), "ca.pem") || c.Routes != "10.20.0.0/16,10.30.0.1/32" || c.DNSDomains != "internal.example" || c.Exclude != "10.20.0.2" {
		t.Fatal("nested fields not mapped correctly")
	}
}
func TestGatewayCAOnlyLoadedWhenVerifying(t *testing.T) {
	for _, protocol := range []string{"easyconnect", "atrust", "topsec"} {
		t.Run(protocol, func(t *testing.T) {
			var reached atomic.Bool
			gateway := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				reached.Store(true)
				w.WriteHeader(http.StatusForbidden)
			}))
			defer gateway.Close()
			path := filepath.Join(t.TempDir(), "profile.yaml")
			cfg := Config{connectionState: connectionState{Username: "demo", Password: "test"}, Protocol: protocol, Server: gateway.URL, Mode: "login", Outbound: "direct",
				Timeout: "2s", CA: path + ".missing"}
			run := func() error { return runConfigured(context.Background(), &cfg, path, io.Discard, false, nil) }
			if err := run(); !os.IsNotExist(err) || reached.Load() {
				t.Fatalf("expected missing CA to stop login, got %v", err)
			}
			cfg.Insecure = true
			if err := run(); !reached.Load() {
				t.Fatalf("login did not reach test gateway with verification disabled: %v", err)
			}
		})
	}
}

func TestDebugConfiguration(t *testing.T) {
	p := writeConfig(t, minimalConfig)
	for command, mode := range map[string]string{"probe": "probe", "login": "login", "routes": "plan", "check": "check"} {
		c, e := loadCommandConfig(p, command, "https://10.0.0.1", true)
		if e != nil || c.Mode != mode {
			t.Fatalf("%s: %v", command, e)
		}
		if command == "check" && (!c.TargetInsecure || c.Insecure) {
			t.Fatal("target and gateway verification conflated")
		}
	}
	empty := writeConfig(t, strings.Replace(strings.Replace(minimalConfig, "test-user", "''", 1), "'secret#test'", "''", 1))
	if _, e := loadCommandConfig(empty, "probe", "", false); e != nil {
		t.Fatal(e)
	}
	if _, e := loadConfig(empty); e == nil {
		t.Fatal("missing credentials accepted")
	}
	for _, args := range [][]string{{}, {"debug"}, {"debug", "bad"}, {"debug", "login", "-url", "https://10.0.0.1"}, {"debug", "check", "-config", p}, {"-config", p, "-url", "https://10.0.0.1"}} {
		if e := Run(context.Background(), args, io.Discard); e == nil {
			t.Fatalf("invalid command accepted: %v", args)
		}
	}
}
func TestExamples(t *testing.T) {
	for _, name := range []string{"easyconnect", "topsec", "atrust"} {
		b, e := os.ReadFile("../../configs/" + name + ".example.yaml")
		if e != nil {
			t.Fatal(e)
		}
		p := writeConfig(t, string(b))
		if _, e = loadCommandConfig(p, "probe", "", false); e != nil {
			t.Fatalf("%s: %v", name, e)
		}
	}
}
func TestNoEnvCredentialFallback(t *testing.T) {
	t.Setenv("UNEASYCONNECT_USERNAME", "test")
	t.Setenv("UNEASYCONNECT_PASSWORD", "test")
	if _, e := loadConfig("../../configs/easyconnect.example.yaml"); e == nil {
		t.Fatal("environment replaced credentials")
	}
}

func TestStaticHostsConfig(t *testing.T) {
	config := minimalConfig + "  hosts:\n    APP.Internal.: 10.0.0.8\n"
	path := writeConfig(t, config)
	c, err := loadCommandConfig(path, "check", "https://app.internal", false)
	if err != nil || c.Hosts["app.internal"][0].String() != "10.0.0.8" {
		t.Fatalf("%+v %v", c.Hosts, err)
	}
	if tun, err := loadConfig(path); err != nil || tun.Hosts["app.internal"][0].String() != "10.0.0.8" {
		t.Fatalf("TUN mapping: %v", err)
	}
	for _, mapping := range []string{"'*.internal': 10.0.0.8", "app: ::1", "app: 127.0.0.1", "app: 0.0.0.0", "app: 224.0.0.1", "app: 169.254.0.1", "'10.0.0.1': 10.0.0.8", "app: 10.0.0.1\n    APP.: 10.0.0.2"} {
		_, err := loadCommandConfig(writeConfig(t, minimalConfig+"  hosts:\n    "+mapping+"\n"), "check", "https://app.internal", false)
		if err == nil {
			t.Fatalf("accepted %s", mapping)
		}
	}
}

func TestSocksHostsWithoutDNSServer(t *testing.T) {
	s := strings.Replace(minimalConfig, "  mode: tun", "  mode: socks\n  socks_listen: 127.0.0.1:1081\n  hosts:\n    verify: 10.0.0.1\n    use_proxy: 10.0.0.2", 1)
	c, err := loadConfig(writeConfig(t, s))
	if err != nil || len(c.Hosts) != 2 || c.DNS != "" {
		t.Fatalf("hosts=%v dns=%s err=%v", c.Hosts, c.DNS, err)
	}
}

func TestEasyConnectHIDConfig(t *testing.T) {
	id96 := strings.Repeat("a1", 48)
	valid := strings.Replace(minimalConfig, "network:", "  easyconnect:\n    hid:\n      id: '"+id96+"'\n      mac: 'AA:BB:CC:DD:EE:FF'\n      hostname: 'workstation'\nnetwork:", 1)
	c, err := loadConfig(writeConfig(t, valid))
	if err != nil || c.EasyConnectHID == nil || c.EasyConnectHID.AllHID != strings.ToUpper(id96) || c.EasyConnectHID.HID != strings.ToUpper(id96[:32]) || c.EasyConnectHID.MAC != "aa-bb-cc-dd-ee-ff" {
		t.Fatalf("unexpected HID config: %+v err=%v", c.EasyConnectHID, err)
	}
	emptyBlock := strings.Replace(minimalConfig, "network:", "  easyconnect:\n    hid: {}\nnetwork:", 1)
	c, err = loadConfig(writeConfig(t, emptyBlock))
	if err != nil || c.EasyConnectHID != nil {
		t.Fatalf("empty HID block should keep automatic mode: %+v err=%v", c.EasyConnectHID, err)
	}
	for name, snippet := range map[string]string{
		"short id":        "id: 'deadbeef'",
		"mac without id":  "mac: 'aa-bb-cc-dd-ee-ff'",
		"host without id": "hostname: 'demo'",
		"bad mac":         "id: '" + strings.Repeat("1", 32) + "'\n      mac: 'not-a-mac'",
	} {
		t.Run(name, func(t *testing.T) {
			raw := strings.Replace(minimalConfig, "network:", "  easyconnect:\n    hid:\n      "+snippet+"\nnetwork:", 1)
			if _, err := loadConfig(writeConfig(t, raw)); err == nil {
				t.Fatalf("accepted invalid HID config %s", name)
			}
		})
	}
}

func TestTOTPProfiles(t *testing.T) {
	const secret = "JBSWY3DPEHPK3PXP"
	const shared = "\n  totp_secret: " + secret
	const legacy = "\n  easyconnect: {totp_secret: " + secret + "}"
	for _, tc := range []struct {
		input   string
		invalid bool
	}{
		{"atrust" + shared, false},
		{"atrust\n  totp_secret: BAD!", true},
		{"easyconnect\n  totp_secret: ABC", true},
		{"easyconnect\n  easyconnect: {totp_secret: ABC}", true},
		{"easyconnect" + shared, false},
		{"easyconnect" + legacy, false},
		{"easyconnect" + shared + legacy, false},
		{"topsec" + shared, false},
		{"topsec" + legacy, true},
		{"topsec" + shared + "\n  totp_code: '123456'", true},
		{"topsec\n  totp_secret: BAD!", true},
		{"easyconnect" + legacy + "\n  totp_secret: OTHER", true},
	} {
		path := writeConfig(t, strings.Replace(minimalConfig, "easyconnect", tc.input, 1))
		cfg, err := loadConfig(path)
		if tc.invalid {
			if err == nil {
				t.Fatal("invalid TOTP settings accepted")
			}
			continue
		}
		if err != nil || cfg.TOTPSecret != secret {
			t.Fatal("missing TOTP configuration", err)
		}
		f, err := OpenProfile(path)
		if err != nil || f.VPN.TOTPSecret != secret {
			t.Fatal("missing editor secret", err)
		}
		if err = f.Save(path); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(path)
		if err != nil || strings.Count(string(b), "totp_secret:") != 1 {
			t.Fatal("expected one saved secret", err)
		}
	}
}

func TestATrustLoginMethodValidation(t *testing.T) {
	for _, tc := range []struct {
		method, user, password string
		valid                  bool
	}{
		{"cas", "", "", true}, {"https_oauth2", "", "", true}, {"cas", "demo", "password", false}, {"https_oauth2", "", "secret", false}, {"sms", "13812345678", "", true}, {"sms", "+8613812345678", "", true}, {"sms", "demo", "", false}, {"sms", "", "", false}, {"sms", "13812345678", "secret", false}, {"password", "demo", "", false}, {"other", "demo", "secret", false},
	} {
		data := "vpn: {protocol: atrust, server: 'https://vpn.example.com', username: '" + tc.user + "', password: '" + tc.password + "', atrust: {login_method: " + tc.method + "}}\nnetwork: {mode: tun}\n"
		cfg, err := loadConfig(writeConfig(t, data))
		if (err == nil) != tc.valid || (err == nil && cfg.ATrustMethod != tc.method) {
			t.Errorf("method %s valid=%t err=%v", tc.method, tc.valid, err)
		}
	}
}

func TestTOTPLinkImport(t *testing.T) {
	const key = "JBSWY3DPEHPK3PXP"
	const link = "otpauth://totp/Private:demo?secret=" + key + "&issuer=Private"
	for _, invalid := range []string{link + "&digits=8", link + "&period=60", link + "&algorithm=SHA256", link + "&secret=" + key, link + "&bad=%", strings.Replace(link, "totp/", "hotp/", 1), "otpauth://totp/Private?issuer=demo"} {
		if _, err := parseTOTPSecret(invalid); err == nil || strings.Contains(err.Error(), key) || strings.Contains(err.Error(), "Private") {
			t.Fatal("invalid link accepted or echoed")
		}
	}
	for _, protocol := range []string{"atrust", "easyconnect"} {
		path := writeConfig(t, strings.Replace(minimalConfig, "easyconnect", protocol, 1))
		f, err := OpenProfile(path)
		if err != nil {
			t.Fatal(err)
		}
		f.VPN.TOTPSecret = link + "&algorithm=SHA1&digits=6&period=30"
		if err = f.Save(path); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(path)
		if err != nil || strings.Contains(string(data), "Private") || f.VPN.TOTPSecret != key {
			t.Fatal("link not normalized")
		}
		cfg, err := loadConfig(path)
		if err != nil || cfg.TOTPSecret != key {
			t.Fatal("invalid persisted key", err)
		}
	}
}

func TestTopsecDeviceValidation(t *testing.T) {
	path := writeConfig(t, strings.Replace(minimalConfig, "easyconnect", "topsec\n  topsec: {device_id: invalid}", 1))
	if _, err := loadConfig(path); err == nil || !strings.Contains(err.Error(), "vpn.topsec.device_id") {
		t.Fatal(err)
	}
}

func TestNetworkModeRetainsInactiveFields(t *testing.T) {
	for _, tc := range []struct{ mode, want string }{{"auto", "auto"}, {"global", "0.0.0.0/0"}, {"manual", "10.0.0.0/8"}} {
		cfg, err := loadConfig(writeConfig(t, minimalConfig+"  tun_routes:\n    mode: "+tc.mode+"\n    include: [10.0.0.0/8]\n    exclude: [192.168.0.0/16]\n  dns:\n    mode: disabled\n    servers: [10.0.0.53]\n    domains: [corp.example]\n"))
		if err != nil || cfg.Routes != tc.want || cfg.Exclude != "192.168.0.0/16" || cfg.DNS != "" || cfg.DNSDomains != "" {
			t.Fatalf("mode %s: %v %s", tc.mode, err, cfg.Routes)
		}
	}
}

func TestSOCKSIgnoresTUNDomains(t *testing.T) {
	data := strings.Replace(minimalConfig, "mode: tun", "mode: socks\n  socks_listen: 127.0.0.1:0", 1) + "  dns: {mode: auto, domains: [corp.example]}\n"
	path := writeConfig(t, data)
	cfg, err := loadConfig(path)
	if err != nil || cfg.DNSDomains != "" || cfg.DNS != "auto" {
		t.Fatal("unexpected SOCKS DNS", err)
	}
	plan, err := loadCommandConfig(path, "routes", "", false)
	if err != nil || plan.DNSDomains != "corp.example" {
		t.Fatal("diagnostic route plan lost TUN domains", err)
	}
}
