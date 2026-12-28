package client

import (
	"context"
	"strings"
	"testing"
)

func TestInactiveSource(t *testing.T) {
	t.Setenv("UEC_REVIEW_MODE", "unified_socks")
	t.Setenv("UEC_REVIEW_LISTEN", "")
	for _, mode := range []string{"unified_socks", "{env: UEC_REVIEW_MODE}", "tun"} {
		s := strings.Replace(minimalConfig, "mode: tun", "mode: "+mode+"\n  socks_listen: {env: UEC_REVIEW_LISTEN}", 1)
		c, err := loadConfig(writeConfig(t, s))
		t.Logf("mode=%s normalized=%s err=%v", mode, c.Mode, err)
		if err != nil {
			t.Error("unused listener should not be resolved")
		}
	}
}

func TestStaticValidationWithSources(t *testing.T) {
	t.Setenv("UEC_REVIEW_TIMEOUT", "15s")
	for _, ext := range []bool{false, true} {
		var f ProfileFile
		f.VPN.Protocol = "atrust"
		f.VPN.Server = "https://vpn.example"
		f.VPN.ATrust = &ATrustOptions{LoginMethod: "cas"}
		f.Network.Mode = "unified_socks"
		f.Connection.Timeout = "15s"
		if ext {
			f.Sources = Sources{"connection.timeout": ValueSource{Env: "UEC_REVIEW_TIMEOUT"}}
		}
		path := t.TempDir() + "/saved.yaml"
		err := f.Save(path)
		t.Logf("external timeout=%t: Save: %v", ext, err)
		if err == nil {
			_, loadErr := loadConfig(path)
			t.Errorf("invalid mode combination saved. Runtime: %v", loadErr)
		}
	}
}

func TestInactiveCommandsAreNotAuthorized(t *testing.T) {
	t.Setenv("UEC_MODE", "unified_socks")
	t.Setenv("UEC_TRANSPORT", "direct")
	t.Setenv("UEC_DNS", "disabled")
	path := writeConfig(t, strings.Replace(minimalConfig, "mode: tun", `mode: {env: UEC_MODE}
  socks_listen: {command: [unused-listener]}
  tun_routes:
    mode: {command: [unused-routes]}
    include: {command: [unused-include]}
  dns:
    mode: {env: UEC_DNS}
    domains: {command: [unused-domains]}
    servers: {command: [unused-servers]}
connection:
  transport: {env: UEC_TRANSPORT}
  proxy_url: {command: [unused-proxy]}
  ssh:
    host: {command: [unused-ssh]}`, 1))
	confirm := func(_ context.Context, _ string, message string) bool {
		if strings.Contains(message, "unused-") {
			t.Fatalf("requested inactive command: %s", message)
		}
		return true
	}
	for _, task := range []string{"", "probe", "resources", "login", "check"} {
		cfg, err := loadRuntime(t.Context(), path, task, "https://target.example", false, confirm)
		if err != nil {
			t.Fatalf("%s: %v", task, err)
		}
		if task == "" && cfg.Mode != "unified_socks" {
			t.Fatal(cfg.Mode)
		}
		if task != "" && cfg.resolved["network.mode"] != "" {
			t.Fatal("diagnostic resolved access mode")
		}
	}
	t.Setenv("UEC_MODE", "socks")
	if _, err := loadRuntime(t.Context(), path, "", "", false, func(_ context.Context, _ string, message string) bool {
		return !strings.Contains(message, "unused-listener")
	}); err == nil || !strings.Contains(err.Error(), "取消") {
		t.Fatal("active command was not gated", err)
	}
}
