package client

import (
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"uneasyconnect/internal/protocol"
)

func TestDeferredProfileValidation(t *testing.T) {
	const ec = "protocol: easyconnect, username: demo, password: demo"
	const ext = "protocol: {env: UEC_PROTOCOL}, username: demo, password: demo"
	for _, tc := range []struct {
		name, vpn, network, connection, want string
		saveOnly                             bool
	}{
		{"missing credentials", "protocol: atrust, atrust: {spa_code: {env: SPA}}", "mode: tun", "", "vpn.username", true},
		{"bad login", "protocol: atrust, atrust: {login_method: invalid, spa_code: {env: SPA}}", "mode: tun", "", "login_method", false},
		{"certificate pair", "protocol: atrust, atrust: {login_method: cert, client_certificate: {cert: cert.pem}, auth_domain: {env: DOMAIN}}", "mode: tun", "", "cert and key", false},
		{"certificate TLS", "protocol: easyconnect, easyconnect: {login_method: cert, hid: {id: {env: HID}}, client_certificate: {cert: cert.p12}}", "mode: tun", "tls: {verify: false}", "证书登录需要开启", false},
		{"HID metadata", ec + ", easyconnect: {hid: {id: {env: HID}, mac: invalid}}", "mode: tun", "", "hid.mac", false},
		{"topsec login", "protocol: topsec, topsec: {device_id: {env: DEVICE}, login_method: invalid}", "mode: tun", "", "login_method", false},
		{"topsec credentials", "protocol: topsec, topsec: {device_id: {env: DEVICE}, login_method: sms}", "mode: tun", "", "vpn.username", true},
		{"external protocol", ext, "mode: invalid", "", "network.mode", false},
		{"reserved DNS", ext, "mode: tun, dns: {mode: manual, servers: [169.254.1.1]}", "", "DNS", false},
		{"unified reserved DNS", ec, "mode: unified_socks, dns: {mode: manual, servers: [169.254.1.1]}", "", "DNS", false},
		{"unified domains", ec, "mode: unified_socks, dns: {mode: auto, domains: [bad..domain]}", "", "分域", false},
		{"unified routes", ec, "mode: unified_socks, routes: {mode: manual, include: [bad]}", "", "包含网段", false},
		{"DNS servers", ec, "mode: tun, dns: {mode: manual, servers: [bad], domains: {env: DOMAINS}}", "", "DNS", false},
		{"DNS domains", ec, "mode: tun, dns: {mode: manual, servers: {env: DNS}, domains: [bad..domain]}", "", "分域", false},
		{"route include", ec, "mode: tun, routes: {mode: manual, include: [bad], exclude: {env: EXC}}", "", "包含网段", false},
		{"route exclude", ec, "mode: tun, routes: {mode: manual, include: {env: INC}, exclude: [bad]}", "", "排除地址", false},
		{"transport", ec, "mode: tun", "transport: broken, proxy_url: {env: PROXY}", "connection.transport", false},
		{"invalid pin", ec, "mode: tun", "tls: {verify: {env: VERIFY}, fingerprint: bad}", "connection.tls.fingerprint", false},
		{"hosts", ec, "mode: tun, hosts: {one.example: {env: APP}, two.example: bad}", "", "network.hosts", false},
		{"tunnel pins", "protocol: atrust, atrust: {tunnel_fingerprints: {'one.example:443': {env: PIN}, 'two.example:443': bad}}", "mode: tun", "", "指纹", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := "vpn: {server: 'https://vpn.example', " + tc.vpn + "}\nnetwork: {" + tc.network + "}\nconnection: {" + tc.connection + "}\n"
			path := writeConfig(t, data)
			_, err := OpenProfile(path)
			if tc.saveOnly && err != nil || !tc.saveOnly && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Errorf("OpenProfile: %v", err)
			}
			// A draft can also be independently assembled in the editor.
			raw, refs, err := decodeProfile([]byte(data))
			if err != nil {
				t.Fatal(err)
			}
			f := ProfileFile{Profile: raw, Sources: refs}
			out := t.TempDir() + "/saved.yaml"
			if err = f.Save(out); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Save: %v", err)
			}
			if _, err = os.Stat(out); !os.IsNotExist(err) {
				t.Error("invalid draft written")
			}
		})
	}
}

func TestDeferredProfilePreservesUnknownFields(t *testing.T) {
	const seed = "JBSWY3DPEHPK3PXP"
	for _, value := range []string{strings.ToLower(seed), "otpauth://totp/demo?secret=" + seed} {
		data := "vpn: {protocol: easyconnect, server: 'https://vpn.example', username: demo, password: demo, totp_secret: '" + value + "', easyconnect: {totp_secret: " + seed + "}}\n" +
			"connection: {tls: {verify: {env: UEC_VERIFY}, fingerprint: '" + strings.Repeat("AB", 32) + "'}}\nnetwork: {mode: tun}\n"
		path := writeConfig(t, data)
		t.Setenv("UEC_VERIFY", "")
		f, err := OpenProfile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err = f.Save(path); err != nil {
			t.Fatal(err)
		}
		if f.Sources["connection.tls.verify"].Env != "UEC_VERIFY" {
			t.Fatal("external verification lost")
		}
		t.Setenv("UEC_VERIFY", "true")
		cfg, err := loadConfig(path)
		if err != nil || cfg.TOTPSecret != seed || cfg.Insecure || len(cfg.fingerprints) != 1 {
			t.Fatal("valid configuration rejected", err)
		}
		t.Setenv("UEC_VERIFY", "false")
		if _, err = loadConfig(path); err == nil {
			t.Fatal("runtime ignored insecure setting")
		}
	}
	for _, proto := range []string{"easyconnect", "atrust", "topsec"} {
		data := "vpn: {protocol: " + proto + ", server: 'https://vpn.example', " + proto + ": {login_method: cert, client_certificate: {cert: {env: CERT}, key: {env: KEY}}}}\n" +
			"connection: {transport: ssh, ssh: {host: {env: SSH_HOST}}}\nnetwork: {mode: tun, routes: {mode: manual, include: {env: INC}}, dns: {mode: manual, servers: {env: DNS}}}\n"
		path := writeConfig(t, data)
		f, err := OpenProfile(path)
		if err != nil {
			t.Fatal(proto, err)
		}
		if err = f.Save(path); err != nil || len(f.Sources) != 5 {
			t.Fatal(proto, err)
		}
	}
}

func TestDiagnosticWritebackKeepsNetworkSources(t *testing.T) {
	t.Setenv("UEC_ROUTES", `["10.0.0.0/8"]`)
	for _, cmd := range []string{"probe", "login", "apps", "resources", "routes", "check"} {
		t.Run(cmd, func(t *testing.T) {
			data := "vpn: {protocol: atrust, server: 'https://vpn.example', username: demo, password: demo}\n" +
				"network: {mode: {command: [unused-mode]}, routes: {mode: manual, include: {env: UEC_ROUTES}}} # keep\n"
			path := writeConfig(t, data)
			cfg, err := loadCommandConfig(path, cmd, "https://target.example", false)
			if err != nil {
				t.Fatal(err)
			}
			t.Setenv("UEC_ROUTES", "")
			if cmd != "check" {
				ui := &recordCertificateUI{selection: []int{0}}
				cfg.session = &session{manager: &Manager{CertificateUI: ui}}
				failure := &protocol.FingerprintMismatch{Certificates: []protocol.GatewayCertificate{{SHA256: strings.Repeat("BB", 32)}}}
				if err = cfg.confirmGateway(t.Context(), failure); err != nil || ui.saves != 1 {
					t.Fatal("fingerprint was not committed", err)
				}
			}
			if cmd != "probe" {
				cfg.passwordChanged("updated")
			}
			f, err := OpenProfile(path)
			if err != nil || f.revision != cfg.revision || f.Sources["network.routes.include"].Env != "UEC_ROUTES" || len(f.Sources["network.mode"].Command) != 1 {
				t.Fatal("lost revision or network sources", err)
			}
			if (cmd != "check") != (f.Connection.TLS.Fingerprint != "") || (cmd != "probe") != (f.VPN.Password == "updated") {
				t.Fatal("wrong fields persisted")
			}
			b, err := os.ReadFile(path)
			if err != nil || !strings.Contains(string(b), "# keep") || strings.Contains(string(b), "10.0.0.0") {
				t.Fatal("writeback changed unrelated fields", err)
			}
		})
	}
}

func TestProtocolFactoryFailureReturnsNil(t *testing.T) {
	for _, proto := range []string{"atrust", "easyconnect", "topsec"} {
		c, err := newProtocolClient(t.Context(), &Config{Protocol: proto, Mode: "probe"}, "", protocol.Options{}, nil, false)
		if err == nil || c != nil {
			t.Error(proto, "expected nil interface on error")
		}
	}
	// SPA initialization can fail after aTrust already allocated a client.
	opts := protocol.Options{Server: "https://vpn.example", Timeout: time.Second, Dialer: &net.Dialer{}}
	cfg := &Config{Protocol: "atrust", Mode: "probe", spaAddress: "other.example:443"}
	if c, err := newATrustClient(t.Context(), cfg, "", opts, false); err == nil || c != nil {
		t.Fatal("returned closed client")
	}
}

func TestProbeWritebackWithDeferredRoutesAndHID(t *testing.T) {
	data := strings.Replace(minimalConfig, "network:", "  easyconnect: {hid: {id: {command: [unused-hid]}, mac: 'aa:bb:cc:dd:ee:ff'}}\nnetwork:", 1) +
		"  routes: {mode: manual, include: {command: [unused-include]}}\n"
	path := writeConfig(t, data)
	cfg, err := loadCommandConfig(path, "probe", "", false)
	if err != nil {
		t.Fatal(err)
	}
	file, err := cfg.saveFingerprints([]CertificateEntry{{pins: []string{strings.Repeat("AB", 32)}}}, []int{0})
	if err != nil || file.Network.Mode != "tun" || file.Network.Routes.Mode != "manual" || len(file.Sources) != 2 {
		t.Fatal("probe lost network or HID bindings", err)
	}
	if _, err := OpenProfile(path); err != nil {
		t.Fatal(err)
	}
}
