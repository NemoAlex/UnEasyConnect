package client

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"

	"uneasyconnect/internal/atrust"
	"uneasyconnect/internal/atrustref/client/authchallenge"
	"uneasyconnect/internal/easyconnect"
	"uneasyconnect/internal/socks5"
	"uneasyconnect/internal/systemtun"
	"uneasyconnect/internal/topsec"
	"uneasyconnect/internal/vpn"
)

func Run(ctx context.Context, args []string, out io.Writer) error {
	diagnostic := ""
	if len(args) > 0 && args[0] == "debug" {
		if len(args) < 2 {
			return errors.New("usage: uneasyconnect debug {probe|login|routes|check} -config FILE")
		}
		diagnostic = args[1]
		args = args[2:]
		switch diagnostic {
		case "probe", "login", "routes", "check":
		default:
			return errors.New("unknown debug command; use probe, login, routes or check")
		}
	}
	f := flag.NewFlagSet("uneasyconnect", flag.ContinueOnError)
	f.SetOutput(out)
	f.Usage = func() {
		fmt.Fprintln(out, "Usage: uneasyconnect -config FILE [-config FILE ...]\n       uneasyconnect debug {probe|login|routes|check} -config FILE")
		f.PrintDefaults()
	}
	var checkURL string
	var checkInsecure bool
	if diagnostic == "check" {
		f.StringVar(&checkURL, "url", "", "required HTTP(S) target")
		f.BoolVar(&checkInsecure, "insecure", false, "skip target certificate verification (gateway uses configuration)")
	}

	var paths []string
	f.Func("config", "YAML configuration file (repeat for multiple connections)", func(path string) error { paths = append(paths, path); return nil })
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	if len(paths) == 0 {
		return errors.New("-config is required; no default configuration file")
	}
	if len(paths) > 1 {
		if diagnostic != "" {
			return errors.New("debug requires exactly one -config")
		}
		return runMany(ctx, paths, out)
	}
	if diagnostic == "" {
		return Connect(ctx, paths[0], out, nil)
	}
	cfg, err := loadCommandConfig(paths[0], diagnostic, checkURL, checkInsecure)
	if err != nil {
		return err
	}
	return connect(ctx, cfg, paths[0], out, nil)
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
	return superviseSessions(ctx, cfg.Reconnect && (cfg.Mode == "connect" || cfg.Mode == "socks"), out,
		func(ctx context.Context, reconnecting bool, ready func()) error {
			if reconnecting && cfg.session != nil {
				cfg.session.beginRetry()
			}
			onReady := func() {
				ready()
				if observe != nil {
					observe(true)
				}
			}
			if cfg.Outbound == "ssh" {
				return runSSH(ctx, &cfg, path, out, reconnecting, onReady)
			}
			return runConfigured(ctx, &cfg, path, out, reconnecting, onReady)
		}, func(ctx context.Context, d time.Duration) error {
			if observe != nil {
				observe(false)
			}
			return waitReconnect(ctx, d)
		}, time.Now)
}

func runConfigured(ctx context.Context, cfg *Config, configPath string, out io.Writer, reconnecting bool, ready func()) error {
	var err error
	server, proxy, mode := &cfg.Server, &cfg.Proxy, &cfg.Mode
	directValue := cfg.Outbound == "direct"
	direct := &directValue
	insecure := cfg.Insecure
	duration, _ := time.ParseDuration(cfg.Timeout)
	timeout := &duration
	if *mode == "connect" && (cfg.session == nil || cfg.session.openTUN == nil) {
		if err := systemtun.CheckSupport(); err != nil {
			return err
		}
	}
	var d easyconnect.Dialer
	if *direct {
		d = cfg.session.dialer(*timeout)
	} else {
		proxyDialer, err := socks5.New(*proxy, *timeout)
		if err != nil {
			return err
		}
		proxyDialer.Underlay = cfg.session.dialer(*timeout)
		d = proxyDialer
	}
	opts := easyconnect.Options{Server: *server, Dialer: d, Timeout: *timeout, Insecure: insecure}
	var caPEM []byte
	if !insecure && cfg.CA != "" {
		caPEM, err = os.ReadFile(cfg.CA)
		if err != nil {
			return err
		}
		pool, err := x509.SystemCertPool()
		if err != nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(caPEM) {
			return errors.New("CA file contains no valid PEM certificate")
		}
		opts.RootCAs = pool
	}
	opts.ChallengeHandler = cfg.challenge
	if reconnecting {
		opts.NonInteractive = true
		opts.ChallengeHandler = func(context.Context, easyconnect.Challenge) (string, error) {
			return "", errors.New("automatic reconnect requires additional authentication; reconnect manually")
		}
	}
	opts.TOTPSecret = cfg.TOTPSecret
	opts.HID = cfg.EasyConnectHID
	if cfg.ClientCert != "" {
		cert, e := tls.LoadX509KeyPair(cfg.ClientCert, cfg.ClientKey)
		if e != nil {
			return e
		}
		opts.Certificate = &cert
	}
	if insecure {
		fmt.Fprintln(os.Stderr, "Gateway TLS certificate verification disabled (connection.tls.verify: false).")
	}
	if cfg.Protocol == "topsec" && *mode == "probe" {
		c, err := topsec.New(opts)
		if err != nil {
			return err
		}
		defer c.Close()
		result, err := c.Probe(ctx)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(result)
	}
	var c vpnClient
	if cfg.Protocol == "topsec" {
		var tc *topsec.Client
		tc, err = topsec.New(opts)
		if err == nil {
			var id string
			id, err = topsecDeviceID(cfg.TopsecDeviceID, configPath+".topsec-device-id")
			if err == nil {
				err = tc.SetDeviceID(id)
			}
		}
		if err != nil {
			if tc != nil {
				tc.Close()
			}
			return err
		}
		c = &topsecCLI{Client: tc, caPEM: caPEM, cfg: cfg}
	} else if cfg.Protocol == "atrust" {
		var ac *atrust.Client
		ac, err = atrust.New(opts, cfg.ATrustDomain)
		if err == nil {
			if reconnecting {
				ac.SetChallengeHandler(authchallenge.UnsupportedHandler{})
			} else {
				ac.SetChallengeHandler(cfg.atrustChallenge(ctx))
			}
			c = ac
		}
	} else {
		c, err = easyconnect.New(opts)
	}
	if err != nil {
		return err
	}
	defer c.Close()
	if *mode == "probe" {
		var result any
		var err error
		switch v := c.(type) {
		case *atrust.Client:
			result, err = v.Probe(ctx)
		case *easyconnect.Client:
			result, err = v.Probe(ctx)
		}
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(result)
	}
	return runClientSession(ctx, cfg, c, out, reconnecting, ready)
}

func runClientSession(ctx context.Context, cfg *Config, c vpnClient, out io.Writer, reconnecting bool, ready func()) error {
	server, proxy, mode := &cfg.Server, &cfg.Proxy, &cfg.Mode
	directValue := cfg.Outbound == "direct"
	direct := &directValue
	user := &cfg.Username
	listen, routes, domains := &cfg.Listen, &cfg.Routes, &cfg.DNSDomains
	exclude, dns, target := &cfg.Exclude, &cfg.DNS, &cfg.Target
	targetInsecure := &cfg.TargetInsecure
	duration, _ := time.ParseDuration(cfg.Timeout)
	timeout := &duration
	password := cfg.Password
	var loginErr error
	if ec, ok := c.(*easyconnect.Client); ok {
		if reconnecting {
			loginErr = ec.Login(ctx, *user, password)
		} else {
			loginErr = loginInteractivePassword(ctx, ec, cfg)
		}
	} else {
		loginErr = c.Login(ctx, *user, password)
	}
	if err := loginErr; err != nil {
		return err
	}
	if *mode == "login" {
		fmt.Fprintln(out, "Password authentication succeeded. No data tunnel has been established.")
		return nil
	}
	if *mode == "check" && *target == "" {
		return errors.New("-target required in check mode")
	}
	fmt.Fprintln(out, "Password authentication succeeded; establishing VPN tunnel...")
	var tunnel *easyconnect.Tunnel
	var err error
	if ec, ok := c.(*easyconnect.Client); ok && ec.HasEnrollmentSession() {
		tunnel, err = ec.OpenEnrolledTunnel(ctx, cfg.Username, cfg.Password)
		if err != nil {
			// The ordinary reconnect loop must not replay enrollment startup.
			return &stopReconnectError{err}
		}
	} else {
		tunnel, err = c.OpenTunnel(ctx)
		if err != nil {
			return err
		}
	}
	defer tunnel.Close()
	fmt.Fprintln(out, "VPN virtual IP:", tunnel.IP)
	if *mode == "connect" || *mode == "plan" {
		underlay := *proxy
		if *direct {
			underlay = *server
		}
		p, err := tunPlan(ctx, c, *routes, *dns, *domains, *exclude, underlay)
		if err != nil {
			return err
		}
		if *direct {
			if nodes, ok := c.(interface{ UnderlayEndpoints() []string }); ok {
				for _, endpoint := range nodes.UnderlayEndpoints() {
					ips, e := underlayIPs(ctx, endpoint)
					if e != nil {
						return e
					}
					p.Exclude = append(p.Exclude, ips...)
				}
				p, err = systemtun.Normalize(p)
				if err != nil {
					return err
				}
			}
		}
		if *mode == "plan" {
			return json.NewEncoder(out).Encode(p)
		}
		return runTUN(ctx, c, tunnel, p, cfg.Hosts, out, ready, cfg.session)
	}
	// Resource discovery is best-effort here, as before: manual DNS and hosts
	// remain usable when another protocol cannot supply automatic resources.
	resources, _ := c.Resources()
	var dnsIPs []netip.Addr
	if *dns == "auto" {
		dnsIPs = resources.DNS
	} else if *dns != "" {
		for _, value := range strings.Split(*dns, ",") {
			addr, err := netip.ParseAddr(strings.TrimSpace(value))
			if err != nil {
				return errors.New("invalid DNS server IP")
			}
			dnsIPs = append(dnsIPs, addr)
		}
	}
	if tunnel.Policy != nil {
		tunnel.Policy.SetDNS(dnsIPs)
	}
	network, err := vpn.New(tunnel, dnsIPs, resources.Hosts, cfg.Hosts)
	if err != nil {
		return &stopReconnectError{err}
	}
	defer network.Close()
	if *mode == "socks" {
		host, _, err := net.SplitHostPort(*listen)
		if err != nil || !net.ParseIP(host).IsLoopback() {
			return errors.New("-listen must use a loopback IP")
		}
		ln, err := net.Listen("tcp", *listen)
		if err != nil {
			return &stopReconnectError{err}
		}
		defer ln.Close()
		if err := cfg.session.reserveListener(ln.Addr().String()); err != nil {
			return &stopReconnectError{err}
		}
		cfg.Listen = ln.Addr().String()
		runCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		result := make(chan error, 1)
		go func() { result <- socks5.Serve(runCtx, ln, network) }()
		fmt.Fprintln(out, "VPN ready; local SOCKS5:", ln.Addr())
		ready()
		ticker := time.NewTicker(60 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				cancel()
				<-result
				return nil
			case err := <-network.Errors():
				cancel()
				<-result
				return fmt.Errorf("VPN data channel closed: %w", err)
			case err := <-result:
				return err
			case <-ticker.C:
				if err := c.KeepAlive(ctx); err != nil {
					cancel()
					<-result
					return fmt.Errorf("VPN keepalive: %w", err)
				}
				fmt.Fprintln(out, "VPN session keepalive succeeded")
			}
		}
	}
	transport := &http.Transport{DialContext: network.DialContext, TLSClientConfig: &tls.Config{InsecureSkipVerify: *targetInsecure}, TLSHandshakeTimeout: *timeout}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: *timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, "GET", *target, nil)
	if err != nil {
		return err
	}
	response, err := client.Do(req)
	if err != nil {
		select {
		case tunnelErr := <-network.Errors():
			return fmt.Errorf("VPN data channel: %w", tunnelErr)
		default:
			return err
		}
	}
	defer response.Body.Close()
	b, err := io.ReadAll(io.LimitReader(response.Body, 4096))
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "VPN target HTTP status: %d; content-type: %s; sampled bytes: %d\n", response.StatusCode, response.Header.Get("Content-Type"), len(b))
	return nil
}

type vpnClient interface {
	Close()
	Login(context.Context, string, string) error
	OpenTunnel(context.Context) (*easyconnect.Tunnel, error)
	Resources() (easyconnect.Resources, error)
	KeepAlive(context.Context) error
}
