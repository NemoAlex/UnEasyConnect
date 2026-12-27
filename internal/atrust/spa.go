package atrust

import (
	"context"
	"errors"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	ref "uneasyconnect/internal/atrustref/client/atrust"
	"uneasyconnect/internal/atrustref/client/atrust/auth"
	"uneasyconnect/internal/atrustspa"
	"uneasyconnect/internal/diagnostic"
	"uneasyconnect/internal/easyconnect"
)

func (c *Client) EnableSPA(address, code string) error {
	if c.session != nil || c.closed {
		return errors.New("请断开连接后再修改 SPA 安全码")
	}
	if !strings.EqualFold(address, net.JoinHostPort(c.host, strconv.Itoa(c.port))) {
		return errors.New("SPA 接入地址与当前网关不一致")
	}
	dialer, err := atrustspa.New(address, code, c.device, c.d.Dialer.DialContext)
	if err == nil {
		c.d.spa = dialer
		c.d.spaGateway = address
	}
	return err
}

func (d *transport) SPAEnabled() bool { return d.spa != nil }

// The login HTTP client must not inherit the tunnel node list. In particular,
// a redirect or a separate certificate-auth port is not a tunnel dial.
func (d *transport) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if d.spa == nil || !strings.EqualFold(d.spaGateway, address) || !strings.HasPrefix(network, "tcp") {
		return d.Dialer.DialContext(ctx, network, address)
	}
	// Resolve once per connection. The HTTP transport still owns the original
	// authority for SNI, hostname checks, pins and cookies.
	targets, err := d.spaDestinations(ctx, address)
	if err != nil {
		return nil, err
	}
	return d.dialSPAGateway(ctx, network, targets)
}

func (d *transport) dialSPAGateway(ctx context.Context, network string, targets []netip.AddrPort) (net.Conn, error) {
	targets = slices.DeleteFunc(targets, func(target netip.AddrPort) bool {
		return network == "tcp4" && !target.Addr().Is4() || network == "tcp6" && !target.Addr().Is6()
	})
	for i, target := range targets {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		// Leave time for another address if a firewall silently drops TCP.
		// Only the socket dial is retried, never TLS or a login request.
		if i == len(targets)-1 {
			return d.spa.DialContext(ctx, network, target.String())
		}
		budget := time.Second
		if deadline, ok := ctx.Deadline(); ok {
			budget = min(budget, time.Until(deadline)/time.Duration(len(targets)-i))
		}
		attempt, cancel := context.WithTimeout(ctx, budget)
		conn, err := d.spa.DialContext(attempt, network, target.String())
		cancel()
		if err == nil {
			return conn, nil
		}
	}
	return nil, errors.New("SPA 网关没有可用的 IP 地址")
}

func (d *transport) verifiedGateway() bool {
	return d.config != nil && (!d.config.InsecureSkipVerify || d.config.VerifyConnection != nil)
}

func (d *transport) nodeSnapshot() map[string]bool {
	d.spaMu.RLock()
	defer d.spaMu.RUnlock()
	return d.spaNodes
}

func (d *transport) validSPAEndpoint(address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return false
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return d.validSPAIP(ip)
	}
	_, err = easyconnect.NormalizeHost(host)
	return err == nil
}

// Publish only a complete snapshot. Authentication requests retain their
// separate, gateway-only scope even after a tunnel list update.
func (d *transport) ConfigureSPANodes(groups map[string]ref.NodeGroup) error {
	nodes := make(map[string]bool)
	verified := d.verifiedGateway()
	for _, group := range groups {
		for _, address := range slices.Concat(group.WAN, group.LAN) {
			if !verified && !strings.EqualFold(address, d.spaGateway) {
				return errors.New("多节点 SPA 需要验证网关证书，请启用证书验证或配置网关指纹")
			}
			if !d.validSPAEndpoint(address) {
				return errors.New("SPA 隧道节点地址无效")
			}
			nodes[address] = true
		}
	}
	d.spaMu.Lock()
	d.spaNodes = nodes
	d.spaMu.Unlock()
	return nil
}

// Keep the advertised authority for SNI and pins. The UDP and TCP destinations
// must use the same DNS answer and port, including during line failover.
func (d *transport) DialNodeContext(ctx context.Context, network, address, target string) (net.Conn, error) {
	if d.spa == nil {
		return d.Dialer.DialContext(ctx, network, target)
	}
	nodes := d.nodeSnapshot()
	if nodes != nil && !nodes[address] {
		// A route monitor may still hold a previous generation of lines.
		return nil, errors.New("SPA 隧道节点不在当前列表中")
	}
	if nodes == nil && !strings.EqualFold(address, d.spaGateway) {
		return d.Dialer.DialContext(ctx, network, target)
	}
	host, port, err := net.SplitHostPort(address)
	dst, dstErr := netip.ParseAddrPort(target)
	if err != nil || dstErr != nil || port != strconv.Itoa(int(dst.Port())) {
		return nil, errors.New("SPA 隧道节点需要解析后的 IP 和原始端口")
	}
	ip := dst.Addr().Unmap()
	if !d.validSPAIP(ip) {
		return nil, errors.New("SPA 隧道节点地址无效")
	}
	if literal, err := netip.ParseAddr(host); err == nil && literal.Unmap() != ip {
		return nil, errors.New("SPA 隧道节点 IP 不匹配")
	}
	return d.spa.DialContext(ctx, network, target)
}

func (d *transport) validSPAIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	gateway, _, _ := net.SplitHostPort(d.spaGateway)
	local := net.ParseIP(gateway).IsLoopback() || strings.EqualFold(gateway, "localhost")
	if ip.Zone() != "" || !(ip.IsGlobalUnicast() || local && ip.IsLoopback()) {
		return false
	}
	// The TUN plan was built before later DNS or resource updates.
	d.spaMu.RLock()
	routed := d.spaRouted
	d.spaMu.RUnlock()
	return routed == nil || !routed(ip)
}

// Keep the resource refresh on the session heartbeat even when SPA has
// its own cadence. KeepAlive holds sessionMu until this round ends.
func (c *Client) refreshSPA(ctx context.Context) error {
	if c.core != nil && c.d.verifiedGateway() {
		err := c.syncSPANodes(ctx)
		if errors.Is(err, auth.ErrSessionInvalid) {
			c.spaPlan.stop()
			return easyconnect.ErrSessionExpired
		}
		diagnostic.Printf(ctx, "atrust.spa sync=%s nodes=%d", diagnostic.Result(err), len(c.d.nodeSnapshot()))
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if c.spaPlan.interval == 0 {
		c.periodicSPA(ctx)
	}
	return nil
}

func (c *Client) syncSPANodes(ctx context.Context) error {
	// Leave room for UDP even if the optional resource refresh stalls.
	timeout := 5 * time.Second
	if deadline, ok := ctx.Deadline(); ok {
		timeout = min(timeout, time.Until(deadline)/2)
	}
	fetch, cancel := context.WithTimeout(ctx, timeout)
	raw, err := c.session.RefreshAppList(fetch)
	cancel()
	// Any HTTP response, including a module failure, can replace the SID.
	snapshot, snapshotErr := c.session.Snapshot()
	if snapshotErr != nil {
		return snapshotErr
	}
	c.core.UpdateSession(snapshot.SID, c.session.TunnelKey())
	if err != nil {
		return err
	}
	groups, err := ref.SPANodeGroups(raw, c.host)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := c.d.ConfigureSPANodes(groups); err != nil {
		return err
	}
	c.core.UpdateSPALines(groups)
	return nil
}

func (d *transport) spaDestinations(ctx context.Context, address string) ([]netip.AddrPort, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return nil, errors.New("SPA 端口无效")
	}
	var ips []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		ips = []netip.Addr{ip}
	} else if direct, ok := d.Dialer.(*net.Dialer); ok {
		resolver := direct.Resolver
		if resolver == nil {
			resolver = net.DefaultResolver
		}
		lookup, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		ips, err = resolver.LookupNetIP(lookup, "ip", host)
		if err != nil {
			return nil, err
		}
	}
	var dst []netip.AddrPort
	for _, ip := range ips {
		target := netip.AddrPortFrom(ip.Unmap(), uint16(n))
		if d.validSPAIP(ip) && !slices.Contains(dst, target) {
			dst = append(dst, target)
		}
	}
	return dst, nil
}

// De-duplicate actual endpoints across regions, aliases and DNS results.
// A slow DNS lookup or UDP write must not stall the entire list.
func (c *Client) periodicSPA(ctx context.Context) {
	proxies := c.spaPlan.periodicProxies(c.core != nil)
	addresses := slices.Concat([]string{c.d.spaGateway}, proxies, slices.Sorted(maps.Keys(c.d.nodeSnapshot())))
	var mu sync.Mutex
	seen := make(map[netip.AddrPort]bool)
	var failed, skipped int
	var workers sync.WaitGroup
	const limit = 8
	for start := range min(limit, len(addresses)) {
		workers.Go(func() {
			for i := start; i < len(addresses) && ctx.Err() == nil; i += limit {
				targets, _ := c.d.spaDestinations(ctx, addresses[i])
				if len(targets) == 0 {
					mu.Lock()
					skipped++
					mu.Unlock()
				}
				for _, dst := range targets {
					mu.Lock()
					duplicate := seen[dst]
					seen[dst] = true
					mu.Unlock()
					if duplicate || ctx.Err() != nil {
						continue
					}
					if err := c.d.spa.KnockContext(ctx, dst.String()); err != nil {
						mu.Lock()
						failed++
						mu.Unlock()
					}
				}
			}
		})
	}
	workers.Wait()
	diagnostic.Printf(ctx, "atrust.spa periodic targets=%d skipped=%d failed=%d", len(seen), skipped, failed)
}
