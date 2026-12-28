package main

import (
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"uneasyconnect/internal/diagnostic"
)

func TestCopyReport(t *testing.T) {
	dir := t.TempDir()
	var c *controller
	opts := []nsgotest.Option{nsgotest.Storage(map[string]string{})}
	if nsgotest.Target() == "" {
		opts = append(opts, nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	}
	app := nsgotest.StartApp(t, func(cx *core.Scope) {
		c = start(cx, dir)
		c.log("office.yaml", "[DEBUG] private-error")
		diagnostic.Start(c.reportContext(t.Context(), "other.yaml"), "atrust")
		ctx := diagnostic.Start(c.reportContext(t.Context(), "office.yaml"), "topsec")
		diagnostic.Printf(ctx, "tun.route.rule prefix=192.0.2.0/24 protocol=6 ports=443~8443")
		c.showLogs("office.yaml")
	}, opts...)
	win := app.Surface("title:会话日志 · office")
	win.Press("DEBUG")
	if win.Exists("text:DEBUG 日志包含 IP、网段和端口") {
		t.Fatal("unexpected DEBUG log notice")
	}
	win.Find("text:protocol=topsec")
	win.Press("复制报障日志")
	win.Find("text:已复制 DEBUG 日志")
	var got string
	app.Post(func() { c.app.ReadClipboard(func(s string) { got = s }) })
	app.Advance(50 * time.Millisecond)
	header, _, _ := strings.Cut(got, "\n")
	want := "session.start version=" + currentVersion() + " os=" + runtime.GOOS + " arch=" + runtime.GOARCH + " protocol=topsec"
	if !strings.Contains(header, want) || !strings.HasSuffix(got, " tun.route.rule prefix=192.0.2.0/24 protocol=6 ports=443~8443") || strings.Count(got, "\n") != 1 || strings.Contains(got, "private") {
		t.Fatal(got)
	}
}

func TestReportRestoresTruncatedSessionHeaders(t *testing.T) {
	entries := []reportLine{
		{"start A", "A1"},
		{"start B", "start B"},
		{"start C", "C1"},
		{"start B", "B1"},
		{"start A", "A2"},
	}
	if got := reportText(entries); got != "start A\nA1\nstart B\nstart C\nC1\nB1\nA2" {
		t.Fatal(got)
	}
}
