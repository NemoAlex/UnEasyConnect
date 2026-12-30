package client

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sync/atomic"
	"time"

	diag "uneasyconnect/internal/diagnostic"
)

func Run(ctx context.Context, args []string, out io.Writer) (result error) {
	diagnostic := ""
	if len(args) > 0 && args[0] == "debug" {
		if len(args) < 2 {
			return errors.New("usage: uneasyconnect debug {probe|login|apps|resources|routes|check} -config FILE")
		}
		diagnostic = args[1]
		args = args[2:]
		switch diagnostic {
		case "probe", "login", "apps", "resources", "routes", "check":
		default:
			return errors.New("unknown debug command; use probe, login, apps, resources, routes or check")
		}
	}
	f := flag.NewFlagSet("uneasyconnect", flag.ContinueOnError)
	f.SetOutput(out)
	f.Usage = func() {
		fmt.Fprintln(out, "Usage: uneasyconnect -config FILE [-config FILE ...]\n       uneasyconnect debug {probe|login|apps|resources|routes|check} -config FILE")
		f.PrintDefaults()
	}
	var search string
	if diagnostic == "resources" {
		f.StringVar(&search, "search", "", "filter VPN server resources by keyword")
	}
	var summary bool
	if diagnostic == "probe" {
		f.BoolVar(&summary, "summary", false, "show a readable VPN server compatibility summary")
	}
	var checkURL string
	var checkInsecure bool
	if diagnostic == "check" {
		f.StringVar(&checkURL, "url", "", "required HTTP(S) target")
		f.BoolVar(&checkInsecure, "insecure", false, "skip target certificate verification (VPN server uses configuration)")
	}

	captchaMode := f.String("captcha", "web", "CLI captcha mode: web or terminal")
	debugPath := f.String("debug-log", "", "write only shareable DEBUG diagnostics to a new file (default stderr)")
	gatewaySettings := f.String("network-settings", "", "shared TUN and unified SOCKS5 network YAML file")
	f.StringVar(gatewaySettings, "socks-settings", "", "alias for -network-settings")
	var paths []string
	f.Func("config", "YAML configuration file (repeat for multiple connections)", func(path string) error { paths = append(paths, path); return nil })
	if err := f.Parse(args); err != nil {
		return err
	}
	switch *captchaMode {
	case "web":
	case "terminal":
		ctx = withCaptchaTerminal(ctx)
	default:
		return errors.New("-captcha must be web or terminal")
	}
	if f.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	if len(paths) == 0 {
		return errors.New("-config is required; no default configuration file")
	}
	if len(paths) > 1 && diagnostic != "" {
		return errors.New("debug requires exactly one -config")
	}
	sink := os.Stderr
	if *debugPath != "" {
		file, err := os.OpenFile(*debugPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return fmt.Errorf("创建诊断日志失败，请指定新文件：%w", err)
		}
		defer func() {
			if err := file.Close(); err != nil {
				result = errors.Join(result, err)
			}
		}()
		sink = file
	}
	var failed atomic.Bool
	ctx = diag.WithSink(ctx, func(line string) {
		if _, err := fmt.Fprintln(sink, line); err != nil && *debugPath != "" && failed.CompareAndSwap(false, true) {
			fmt.Fprintln(os.Stderr, "无法继续写入报障日志，请检查可用空间。")
		}
	})
	if *gatewaySettings != "" {
		if _, err := os.Stat(*gatewaySettings); err != nil {
			return err
		}
	}
	m := &Manager{GatewaySettingsPath: *gatewaySettings}
	if len(paths) > 1 {
		return m.runMany(ctx, paths, out)
	}
	if diagnostic == "" {
		return m.Connect(ctx, paths[0], out, nil)
	}
	cfg, err := loadRuntime(ctx, paths[0], diagnostic, checkURL, checkInsecure, nil)
	ctx = diag.Start(ctx, cfg.Protocol)
	if err != nil {
		diag.Printf(ctx, "config.load result=%s", diag.Result(err))
		return err
	}
	cfg.probeSummary = summary
	cfg.resourceSearch = search
	err = connect(ctx, cfg, paths[0], out, nil)
	diag.Printf(ctx, "session.end result=%s", diag.Result(err))
	return err
}

var defaultManager Manager

// Connect runs one VPN session and its automatic retries. The observer receives
// true after the tunnel is ready and false while waiting for a new session.
func Connect(ctx context.Context, path string, out io.Writer, observe func(bool)) error {
	return defaultManager.Connect(ctx, path, out, func(ready bool, _ string) {
		if observe != nil {
			observe(ready)
		}
	})
}

func connect(ctx context.Context, cfg Config, path string, out io.Writer, observe func(bool)) error {
	if len(cfg.resolved) > 0 {
		diag.Printf(ctx, "config dynamic=true")
	} else {
		diag.Printf(ctx, "config mode=%s outbound=%s verify=%t pinned=%t custom_ca=%t client_cert=%t reconnect=%t timeout=%s", cfg.Mode, cfg.Outbound, !cfg.Insecure, len(cfg.fingerprints) > 0, cfg.CA != "", cfg.ClientCert != "", cfg.Reconnect, cfg.Timeout)
	}
	if err := cfg.prepareSPA(ctx, nil); err != nil {
		return err
	}
	attempt := 0
	return superviseSessions(ctx, cfg.TopsecMethod == "" && cfg.ATrustMethod == "" && !cfg.CertLogin && cfg.Reconnect && (cfg.Mode == "connect" || cfg.Mode == "socks" || cfg.Mode == "unified_socks" || cfg.Mode == "web"), out,
		func(ctx context.Context, reconnecting bool, ready func()) (result error) {
			defer func() { result = cfg.maskSourceError(result) }()
			if reconnecting && cfg.session != nil {
				cfg.session.beginRetry()
			}
			attempt++
			start := time.Now()
			diag.Printf(ctx, "attempt.begin n=%d reconnecting=%t", attempt, reconnecting)
			started := false
			onReady := func() {
				started = true
				diag.Printf(ctx, "connection.ready elapsed_ms=%d", time.Since(start).Milliseconds())
				ready()
				if observe != nil {
					observe(true)
				}
			}
			for {
				var err error
				if cfg.Outbound == "ssh" {
					err = runSSH(ctx, &cfg, path, out, reconnecting, onReady)
				} else {
					err = runConfigured(ctx, &cfg, path, out, reconnecting, onReady)
				}
				diag.Printf(ctx, "attempt.end n=%d ready=%t result=%s", attempt, started, diag.Result(err))
				// Never offer to pin an unrelated debug check target or replay an established session.
				if err == nil || started || reconnecting || cfg.Mode == "check" || cfg.editorProbe || ctx.Err() != nil {
					return err
				}
				if err = cfg.confirmGateway(ctx, err); err != nil {
					// Do not replay the initial interactive login if its outcome is unknown.
					if cfg.Protocol != "easyconnect" {
						return &stopReconnectError{err}
					}
					return err
				}
			}
		}, func(ctx context.Context, d time.Duration) error {
			if observe != nil {
				observe(false)
			}
			diag.Printf(ctx, "reconnect.wait delay_ms=%d", d.Milliseconds())
			return waitReconnect(ctx, d)
		}, time.Now)
}
