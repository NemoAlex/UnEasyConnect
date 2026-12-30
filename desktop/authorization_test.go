package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"uneasyconnect/desktop/internal/elevate"
	"uneasyconnect/internal/systemtun"
)

func TestCancelTUNAuthorization(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("uses in-process permission callback")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "office.yaml")
	data := []byte("vpn: {protocol: easyconnect, server: 'https://vpn.example.com', username: demo, password: demo}\nnetwork: {mode: tun}\n")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	var c *controller
	app := nsgotest.StartApp(t, func(cx *core.Scope) {
		c = start(cx, dir)
		c.manager.AcquireTUN = func(context.Context) (systemtun.Backend, func(), error) { return nil, nil, elevate.ErrCanceled }
		c.connect(path)
	}, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	app.WaitUntil(time.Second, func() bool { return !c.active() })
	if c.openWindows != 1 || !strings.Contains(c.history[path], "已取消系统TUN 授权") || !strings.Contains(c.history[path], "连接结束 · 已取消连接") {
		t.Fatalf("unexpected cancellation: %d windows, %s", c.openWindows, c.history[path])
	}
}
