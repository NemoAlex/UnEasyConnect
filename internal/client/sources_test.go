package client

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSourceProcess(t *testing.T) {
	if os.Getenv("UEC_TEST_CHILD") != "1" {
		return
	}
	if err := os.WriteFile(os.Getenv("UEC_TEST_MARKER"), []byte("called"), 0600); err != nil {
		os.Exit(2)
	}
	fmt.Fprintln(os.Stderr, "hidden-stderr")
	fmt.Print(os.Args[len(os.Args)-1] + "\r\n")
	if os.Getenv("UEC_TEST_FAIL") != "" {
		os.Exit(1)
	}
	os.Exit(0)
}

func sourceCommand(t *testing.T, arg string) string {
	t.Helper()
	t.Setenv("UEC_TEST_CHILD", "1")
	t.Setenv("UEC_TEST_MARKER", filepath.Join(t.TempDir(), "ran"))
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	args, _ := json.Marshal([]string{exe, "-test.run=^TestSourceProcess$", "--", arg})
	return "{command: " + string(args) + "}"
}

func TestSourceCredentials(t *testing.T) {
	t.Setenv("UEC_USER", "alice")
	command := sourceCommand(t, " $(test) * $PATH ;  ")
	path := writeConfig(t, strings.NewReplacer("test-user", "{env: UEC_USER}", "'secret#test'", command+"\n  totp_code: {file: otp}").Replace(minimalConfig))
	f, err := OpenProfile(path)
	if err != nil {
		t.Fatal(err)
	}
	if e := f.Save(path); e != nil {
		t.Fatal(e)
	}
	f, err = OpenProfile(path)
	if err != nil || len(f.Sources) != 3 || f.VPN.Password != "" {
		t.Fatal(err, f.Sources)
	}
	ctx := t.Context()
	deny := func(context.Context, string, string) bool { return false }
	if _, err := loadRuntime(ctx, path, "", "", false, deny); err == nil {
		t.Fatal("missing approval")
	}
	if _, err := loadRuntime(ctx, path, "probe", "", false, deny); err != nil {
		t.Fatal(err)
	}
	approve := func(_ context.Context, _ string, message string) bool {
		return strings.Contains(message, "vpn.password")
	}
	cfg, err := loadRuntime(ctx, path, "", "", false, approve)
	if err != nil {
		t.Fatal(err)
	}
	if _, e := os.Stat(os.Getenv("UEC_TEST_MARKER")); !os.IsNotExist(e) {
		t.Fatal("command ran before login")
	}
	if e := cfg.loginValues(ctx); e != nil || cfg.Username != "alice" || cfg.Password != " $(test) * $PATH ;  " {
		t.Fatal("argument boundaries or whitespace", e)
	}
	provider := cfg.otpProvider()
	for _, code := range []string{"012345", "987654", "/rebind"} {
		if err := os.WriteFile(filepath.Join(filepath.Dir(path), "otp"), []byte(code+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		value, e := provider(ctx)
		if code == "/rebind" {
			if e == nil {
				t.Fatal("invalid external code accepted")
			}
		} else if e != nil || value != code {
			t.Fatal("stale TOTP", e)
		}
	}
	t.Setenv("UEC_TEST_FAIL", "1")
	if err = cfg.loginValues(ctx); err == nil || strings.Contains(err.Error(), "hidden-stderr") || strings.Contains(err.Error(), "PATH") {
		t.Fatal("failed command leaked data or fell back")
	}
	cfg.passwordChanged("replacement")
	if err = cfg.loginValues(ctx); err != nil || cfg.Password != "replacement" {
		t.Fatal("retried stale password", err)
	}
	data, _ := os.ReadFile(path)
	if strings.Contains(string(data), "replacement") || strings.Contains(string(data), "alice") || !strings.Contains(string(data), "command:") {
		t.Fatal("source overwritten")
	}
}

func TestSourceTypedValues(t *testing.T) {
	path := writeConfig(t, `vpn:
  protocol: {env: PROTOCOL}
  server: {env: GATEWAY}
  username: alice
  password: literal
  totp_secret: {env: OTP_SEED}
connection:
  reconnect: {env: RECONNECT}
  timeout: {env: TIMEOUT}
  tls:
    verify: {env: VERIFY}
network:
  mode: {env: MODE}
  hosts:
    alice.example: {env: IP}
  dns:
    mode: manual
    servers: {env: DNS}
`)
	f, err := OpenProfile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.Save(path); err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{"PROTOCOL": "easyconnect", "GATEWAY": "https://example.com", "MODE": "tun", "IP": "10.3.4.5", "DNS": `["10.4.3.2"]`, "VERIFY": "true", "RECONNECT": "false", "TIMEOUT": "17s"} {
		t.Setenv(k, v)
	}
	cfg, err := loadConfig(path)
	if err != nil || cfg.Insecure || cfg.Reconnect || cfg.Timeout != "17s" || cfg.DNS != "10.4.3.2" || len(cfg.Hosts["alice.example"]) != 1 {
		t.Fatal("resolution failed", err)
	}
	t.Setenv("OTP_SEED", "JBSWY3DPEHPK3PXP")
	if code, e := cfg.otpProvider()(t.Context()); e != nil || len(code) != 6 {
		t.Fatal(e)
	}
	cfg.passwordChanged("changed")
	f, err = OpenProfile(path)
	if err != nil || f.VPN.Password != "changed" || len(f.Sources) != 9 {
		t.Fatal("lost references", err, f.Sources)
	}
	t.Setenv("DNS", `["private-secret"]`)
	if _, e := loadConfig(path); e == nil || strings.Contains(e.Error(), "private-secret") {
		t.Fatal(e)
	}
	t.Setenv("VERIFY", "yes")
	if _, e := loadConfig(path); e == nil {
		t.Fatal("bad boolean")
	}
}

func TestRejectSource(t *testing.T) {
	for _, s := range []string{"{command: foo}", "{command: []}", "{command: [x, 5]}", "{command: ['']}", "{env: A, file: b}", "{unknown: a}", "{env: ''}", "{file: null}", "{file: a, file: b}", "x\n  totp_secret: {env: KEY}\n  totp_code: {env: CODE}"} {
		if _, _, e := decodeProfile([]byte(strings.Replace(minimalConfig, "test-user", s, 1))); e == nil {
			t.Errorf("accepted %q", s)
		}
	}
}

func TestSourceRedactionAndLimits(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	t.Setenv("PRIVATE_FILE", filepath.Join(dir, "private-path"))
	path := writeConfig(t, minimalConfig+"connection: {tls: {ca: {env: PRIVATE_FILE}}}\n")
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if e := connect(ctx, cfg, path, io.Discard, nil); e == nil || strings.Contains(e.Error(), "private-path") {
		t.Fatal(e)
	}
	oversized := strings.Repeat("x", maxSourceSize+1)
	if err = os.WriteFile(filepath.Join(filepath.Dir(path), "large"), []byte(oversized), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = readSource(ctx, ValueSource{File: "large"}, path, "vpn.password"); err == nil {
		t.Fatal("oversized file")
	}
	var output sourceOutput
	if _, err = io.Copy(&output, strings.NewReader(oversized)); err == nil {
		t.Fatal("oversized command output")
	}
}

func TestSourceMapAndFileImport(t *testing.T) {
	t.Setenv("HOSTS", `{"service.example":"10.0.0.5"}`)
	path := writeConfig(t, strings.Replace(minimalConfig, "test-user", "{file: account}", 1)+"  hosts: {env: HOSTS}\n")
	f, err := OpenProfile(path)
	if err != nil {
		t.Fatal(err)
	}
	f.ResolvePaths()
	if f.Sources["vpn.username"].File != filepath.Join(filepath.Dir(path), "account") {
		t.Fatal("relative path")
	}
	if cfg, e := loadConfig(path); e != nil || len(cfg.Hosts) != 1 {
		t.Fatal(e)
	}
	t.Setenv("HOSTS", `{"service.example":null}`)
	if _, e := loadConfig(path); e == nil {
		t.Fatal("null map value")
	}
	if cfg, e := loadConfig(writeConfig(t, minimalConfig+"  hosts: {env: 10.0.0.1}\n")); e != nil || len(cfg.Hosts["env"]) != 1 {
		t.Fatal(e)
	}
}
