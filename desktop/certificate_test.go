package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"uneasyconnect/internal/client"
)

func TestDesktopCertificate(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("in-process gateway")
	}
	for _, scenario := range []string{"accept", "cancel", "changed", "conflict", "disconnect"} {
		t.Run(scenario, func(t *testing.T) {
			var hits atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); w.WriteHeader(http.StatusForbidden) }))
			defer server.Close()
			dir := t.TempDir()
			path := filepath.Join(dir, "office.yaml")
			data := fmt.Sprintf("vpn: {protocol: easyconnect, server: '%s', username: demo, password: secret}\nnetwork: {mode: socks, socks_listen: '127.0.0.1:0'}\n# preserve\n", server.URL)
			want := fmt.Sprintf("%X", sha256.Sum256(server.Certificate().Raw))
			if scenario == "changed" {
				old := strings.Repeat("12", 32)
				data += "connection: {tls: {fingerprint: '" + old + "'}}\n"
				want = old + ", " + want
			}
			if err := os.WriteFile(path, []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
			var c *controller
			app := nsgotest.StartApp(t, func(cx *core.Scope) { c = start(cx, dir); c.connect(path) }, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
			app.WaitUntil(3*time.Second, func() bool { return c.sessions[path] != nil && c.sessions[path].state == "等待确认证书" })
			if hits.Load() != 0 {
				t.Fatal("request before confirmation")
			}
			win := app.Surface("title:确认 VPN 服务器证书 · office")
			if scenario == "changed" {
				win.Find("text:证书指纹已变更，请重新核对")
			}
			switch scenario {
			case "cancel":
				win.Press("取消连接")
			case "disconnect":
				app.Post(func() { c.stop(path) })
			default:
				if scenario == "conflict" {
					data += "# external\n"
					if err := os.WriteFile(path, []byte(data), 0600); err != nil {
						t.Fatal(err)
					}
				}
				win.Press("加入白名单并重试")
			}
			app.WaitUntil(3*time.Second, func() bool { return !c.active() })
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if scenario == "accept" || scenario == "changed" {
				f, err := client.OpenProfile(path)
				if err != nil || f.Connection.TLS.Fingerprint != want || c.file.Connection.TLS.Fingerprint != want || hits.Load() != 1 || !strings.Contains(string(raw), "# preserve") {
					t.Fatalf("wrong result %s %v hits=%d", raw, err, hits.Load())
				}
			} else if string(raw) != data || hits.Load() != 0 {
				t.Fatal("unconfirmed trust or stale overwrite")
			}
		})
	}
}

func TestDesktopCertificateSelection(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("in-process controller")
	}
	for _, tc := range []struct {
		action string
		want   []int
	}{
		{"all", []int{0, 2}}, {"changed", []int{1}}, {"partial", []int{2}}, {"all-changed", []int{2}},
		{"cancel", nil}, {"close", nil}, {"escape", nil}, {"disconnect", nil},
	} {
		t.Run(tc.action, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			request := client.CertificateRequest{Server: "vpn.example", Entries: []client.CertificateEntry{
				{Address: "node1.example:443", Message: "SHA-256 A"},
				{Address: "node2.example:443", Message: "SHA-256 B", Changed: true},
				{Address: "node3.example:443", Message: "SHA-256 C"},
			}}
			if tc.action == "all-changed" {
				for i := range request.Entries {
					request.Entries[i].Changed = true
				}
			}
			dir := t.TempDir()
			var c *controller
			result := make(chan []int, 1)
			app := nsgotest.StartApp(t, func(cx *core.Scope) {
				c = start(cx, dir)
				c.sessions["office"] = &connection{state: "连接中", cancel: cancel}
				go func() { result <- c.ConfirmCertificates(ctx, "office", request) }()
			}, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
			app.WaitUntil(time.Second, func() bool { return c.sessions["office"].state == "等待确认证书" })
			win := app.Surface("title:确认 VPN 服务器证书 · office")
			if !win.Exists("text:证书指纹已变更，请单独核对并勾选") {
				t.Fatal("missing changed certificate warning")
			}
			win.Find("text:SHA-256 B")
			const submit = "加入白名单并重试"
			if win.Enabled(submit) {
				t.Fatal("no certificate should be selected by default")
			}
			win.Press("id:certificate-3")
			win.Find("text:已选 1 / 3")
			if tc.action == "all-changed" {
				if win.Exists("id:certificate-all") {
					t.Fatal("all certificates changed, select all should be unavailable")
				}
			} else if !win.Find("id:certificate-all").Props.Indeterminate {
				t.Fatal("expected partial selection")
			}
			switch tc.action {
			case "all":
				win.Press("id:certificate-all")
				win.Find("text:已选 2 / 3")
				if win.Find("id:certificate-2").Props.Checked {
					t.Fatal("select all included a changed certificate")
				}
				win.Press(submit)
			case "changed":
				win.Press("id:certificate-2")
				win.Press("id:certificate-all")
				win.Press("id:certificate-all")
				win.Press(submit)
			case "partial", "all-changed":
				win.Press(submit)
			case "cancel":
				win.Press("取消连接")
			case "close":
				win.Close()
			case "escape":
				win.Key("escape")
			case "disconnect":
				app.Post(func() { c.stop("office") })
			}
			app.WaitUntil(time.Second, func() bool { return len(result) > 0 && len(app.Surfaces()) == 1 })
			if got := <-result; !slices.Equal(got, tc.want) || (ctx.Err() != nil) != (tc.want == nil) {
				t.Fatalf("got %v, want %v, context error %v", got, tc.want, ctx.Err())
			}
			app.Post(func() { delete(c.sessions, "office") })
		})
	}
}
