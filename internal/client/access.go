package client

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"uneasyconnect/internal/atrust"
	diag "uneasyconnect/internal/diagnostic"
	"uneasyconnect/internal/protocol"
	"uneasyconnect/internal/socks5"
	"uneasyconnect/internal/vpn"
)

func (route outboundPath) runSystemAccess(ctx context.Context, cfg *Config, c vpnClient, tunnel *protocol.Tunnel, restricted bool, out io.Writer, ready func()) error {
	underlay := route.proxy
	if cfg.Outbound == "direct" {
		underlay = cfg.Server
	}
	p, err := tunPlan(ctx, c, cfg.Routes, cfg.DNS, cfg.DNSDomains, cfg.Exclude, underlay, route.firstHop...)
	if err != nil {
		return err
	}
	if cfg.Outbound == "direct" {
		if nodes, ok := c.(interface{ UnderlayEndpoints() []string }); ok {
			for _, endpoint := range nodes.UnderlayEndpoints() {
				ips, e := underlayIPs(ctx, endpoint)
				if e != nil {
					return e
				}
				p.Exclude = append(p.Exclude, ips...)
			}
		}
	}
	if restricted {
		if err := checkPolicyDNS(ctx, tunnel.Policy, p.DNS); err != nil {
			return err
		}
		p.Guarded = tunnel.Policy.RestrictedAddresses()
	}
	p, err = cfg.session.finalizeTUNPlan(ctx, tunnel.IP, p)
	if err != nil {
		return err
	}
	diag.Printf(ctx, "tun.plan routes=%d excluded=%d dns=%d", len(p.Routes), len(p.Exclude), len(p.DNS))
	if cfg.Mode == "plan" {
		p.Guarded = nil // Transport metadata for the TUN helper only.
		return json.NewEncoder(out).Encode(p)
	}
	return runTUN(ctx, c, tunnel, p, cfg.Hosts, out, ready, cfg.session)
}

func runProxyAccess(ctx context.Context, cfg *Config, c vpnClient, tunnel *protocol.Tunnel, restricted bool, out io.Writer, ready func()) error {
	// Resource discovery is best-effort here, as before: manual DNS and hosts
	// remain usable when another protocol cannot supply automatic resources.
	resources, resourceErr := networkResources(c, false)
	diag.Printf(ctx, "resources dns=%d hosts=%d result=%s", len(resources.DNS), len(resources.Hosts), diag.Result(resourceErr))
	var dnsIPs []netip.Addr
	if cfg.DNS == "auto" {
		dnsIPs = resources.DNS
	} else if cfg.DNS != "" {
		for _, value := range strings.Split(cfg.DNS, ",") {
			addr, err := netip.ParseAddr(strings.TrimSpace(value))
			if err != nil {
				return errors.New("invalid DNS server IP")
			}
			dnsIPs = append(dnsIPs, addr)
		}
	}
	if tunnel.Policy != nil {
		if err := checkPolicyDNS(ctx, tunnel.Policy, dnsIPs); err != nil {
			return err
		}
		tunnel.Policy.SetDNS(dnsIPs)
	}
	network, err := vpn.New(tunnel, dnsIPs, resources.Hosts, cfg.Hosts)
	if err != nil {
		return &stopReconnectError{err}
	}
	defer network.Close()

	if cfg.Mode == "check" {
		return checkHTTP(ctx, cfg, network, out)
	}
	return runSOCKS(ctx, cfg, c, tunnel, network, restricted, out, ready)
}

func runSOCKS(ctx context.Context, cfg *Config, c vpnClient, tunnel *protocol.Tunnel, network *vpn.Network, restricted bool, out io.Writer, ready func()) error {
	if ac, ok := c.(*atrust.Client); ok {
		if err := ac.StartOnline(ctx); err != nil {
			return err
		}
	}
	var result chan error
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var hub *unifiedHub
	if cfg.unified != nil {
		if err := cfg.session.joinUnified(cfg); err != nil {
			return &stopReconnectError{err}
		}
		hub = cfg.session.hub
		var match, scope func(string, uint16) bool
		if ac, ok := c.(*atrust.Client); ok {
			match, scope = ac.TCPMatcher(), ac.TCPConflictMatcher()
		} else if tunnel.Policy != nil {
			match = tunnel.Policy.TCPMatcher()
			scope = match
		} else {
			return &stopReconnectError{errors.New("统一入口缺少网关授权策略")}
		}
		hosts := cfg.Hosts
		allowed := func(host string, port uint16) bool { return len(hosts[host]) == 0 && match(host, port) }
		advertised := func(host string, port uint16) bool { return len(hosts[host]) == 0 && scope(host, port) }
		defer cfg.session.hub.publishWithScope(runCtx, cfg.unifiedOwner(), network, allowed, advertised)()
		fmt.Fprintln(out, "VPN ready; 统一 SOCKS5 网关:", cfg.Listen)
	} else {
		host, _, err := net.SplitHostPort(cfg.Listen)
		if err != nil || !net.ParseIP(host).IsLoopback() {
			return errors.New("-listen must use a loopback IP")
		}
		ln, err := net.Listen("tcp", cfg.Listen)
		diag.Printf(ctx, "socks.listen result=%s", diag.Result(err))
		if err != nil {
			return &stopReconnectError{err}
		}
		defer ln.Close()
		if err := cfg.session.reserveListener(ln.Addr().String()); err != nil {
			return &stopReconnectError{err}
		}
		cfg.Listen = ln.Addr().String()

		result = make(chan error, 1)
		go func() { defer close(result); result <- socks5.Serve(runCtx, ln, network) }()
		defer func() { cancel(); <-result }()
		if cfg.sources["network.socks_listen"].Present() {
			fmt.Fprintln(out, "VPN ready; 独立 SOCKS5 listening")
		} else {
			fmt.Fprintln(out, "VPN ready; 独立 SOCKS5:", ln.Addr())
		}
	}
	if restricted {
		fmt.Fprintln(out, restrictedNotice)
	}
	ready()
	keepalive := newKeepaliveTimer(c)
	defer keepalive.stop()

	return waitOnline(ctx, out, &keepalive, onlineEvents{hub: hub, network: network.Errors(), session: tunnel.SessionErrors(), listener: result})
}

func checkHTTP(ctx context.Context, cfg *Config, network *vpn.Network, out io.Writer) error {
	timeout, _ := time.ParseDuration(cfg.Timeout)
	transport := &http.Transport{DialContext: network.DialContext, TLSClientConfig: &tls.Config{InsecureSkipVerify: cfg.TargetInsecure}, TLSHandshakeTimeout: timeout}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, "GET", cfg.Target, nil)
	if err != nil {
		return err
	}
	response, err := diag.Do(ctx, client, req)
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

const restrictedNotice = "部分资源受限，仅允许访问策略明确授权的端口。"

func checkPolicyDNS(ctx context.Context, policy protocol.RoutePolicy, ips []netip.Addr) error {
	for _, ip := range ips {
		if policy.RestrictedDNS([]netip.Addr{ip}) {
			diag.Printf(ctx, "easyconnect.policy result=failed reason=restricted_dns ip=%s", ip.Unmap())
			return &stopReconnectError{fmt.Errorf("VPN 限制了 %s 可用的端口，无法将它用作 DNS 服务器。请检查 DNS 设置。", ip.Unmap())}
		}
	}
	return nil
}
