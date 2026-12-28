package systemtun

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"slices"
	"time"
)

// A matching interface alone does not prove that the requested prefix exists.
// In particular, a default route must never qualify as a duplicate host route.
type routeInfo struct {
	iface  string
	prefix netip.Prefix
	tunnel bool // positively identified, active point-to-point tunnel
}

type routeOps struct {
	add       func(string, netip.Prefix) error
	lookup    func(context.Context, netip.Addr) (routeInfo, error)
	effective func(context.Context, netip.Addr) (string, error)
}

func systemRoutes() routeOps { return routeOps{addPrefix, lookupRoute, lookupInterface} }

type routeInstaller struct {
	routeOps
	plan      Plan
	name      string
	self      netip.Addr
	installed map[netip.Prefix]bool
	skipped   map[netip.Addr]string
	splits    int
}

// Limit additional OS commands even on a deeply nested competing route tree.
// A split replaces one prefix by two disjoint halves of that same prefix.
const (
	maxRouteSplits  = 128
	maxSkippedHosts = 128
	maxRoutes       = 16384
)

func (i *routeInstaller) event(r netip.Prefix, action, reason string) RouteEvent {
	return RouteEvent{
		Prefix: r, Action: action, Reason: reason,
		Guarded: slices.ContainsFunc(i.plan.Guarded, r.Contains),
		DNS:     slices.ContainsFunc(i.plan.DNS, r.Contains),
	}
}

// Only system-generated interface names go into diagnostics. An arbitrary
// display name may contain an account name or other user input.
func (e RouteEvent) on(info routeInfo) RouteEvent {
	e.Source = "system"
	if info.tunnel {
		e.Source = "tunnel"
	}
	e.Interface = diagnosticInterface(info.iface)
	return e
}

func (i *routeInstaller) fail(r netip.Prefix, stage, reason string, owner ...routeInfo) error {
	e := i.event(r, "failed", reason)
	if len(owner) > 0 {
		e = e.on(owner[0])
		// A different prefix on our own device is not evidence of another VPN.
		if owner[0].iface == i.name {
			e.Source = "system"
		}
	}
	i.plan.report(e)
	failure := &SetupError{Stage: stage, Reason: reason, Prefix: r, Guarded: e.Guarded, Source: e.Source,
		Interface: e.Interface, VPNInterface: diagnosticInterface(i.name)}
	if len(owner) > 0 && owner[0].prefix.IsValid() && owner[0].prefix != r {
		failure.MatchedPrefix = owner[0].prefix
	}
	target, kind := RouteTarget(r), "该网段"
	if r.IsSingleIP() {
		kind = "该地址"
		if e.DNS {
			target = "DNS 服务器 " + target
		} else if slices.Contains(i.plan.Required, r.Addr()) {
			target = "域名映射地址 " + target
		}
	}
	message := "无法通过当前 VPN 访问 " + target + "。请检查网络设置后重试。"
	switch reason {
	case "access_denied":
		message = "没有权限为 " + target + " 修改网络设置。请授予管理员权限后重试。"
	case "timeout":
		message = "检查 " + target + " 的网络设置时超时，请稍后重试。"
	case "lookup_failed", "unreadable":
		message = "无法确认访问 " + target + " 时是否会使用当前 VPN。请检查网络设置后重试。"
	case "limit":
		message = "当前 VPN 与已有网络设置的冲突过多，无法自动解决。请检查其他 VPN 或网络工具，或改用 SOCKS5 模式。"
	case "interface_mismatch", "already_exists":
		if e.Source == "tunnel" {
			message = target + " 正由其他 VPN 或网络工具使用，当前 VPN 无法正常访问" + kind + "。请断开其他 VPN 或退出相关网络工具后重试。"
		} else {
			message = target + " 与当前系统的网络设置冲突，无法通过此 VPN 访问。请检查网络设置，或改用 SOCKS5 模式。"
		}
	case "unavailable":
		if len(i.plan.Routes) > 1 {
			target += " 等地址"
		}
		message = target + " 正由其他 VPN 或网络工具使用，当前 VPN 没有可用的地址。请断开其他 VPN 或退出相关网络工具后重试。"
	case "self":
		message = target + " 与当前 VPN 分配的 IP 地址相同。请联系管理员检查 VPN 设置。"
	}
	failure.Err = errors.New(message)
	return failure
}

func routeReason(err error, fallback string) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, os.ErrPermission):
		return "access_denied"
	}
	return fallback
}

func (i *routeInstaller) existing(r netip.Prefix) (routeInfo, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	info, err := i.lookup(ctx, r.Addr())
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	if err != nil {
		return routeInfo{}, i.fail(r, "route_lookup", routeReason(err, "lookup_failed"))
	}
	if info.iface == "" || !info.prefix.IsValid() {
		return routeInfo{}, i.fail(r, "route_lookup", "unreadable", info)
	}
	if info.prefix != r {
		return routeInfo{}, i.fail(r, "route_verify", "interface_mismatch", info)
	}
	return info, nil
}

// Never change or remove another interface's route. Only EEXIST can trigger
// recovery. The OS must corroborate the collision before we change the plan.
func (i *routeInstaller) install(r netip.Prefix, original bool) error {
	if i.installed[r] {
		return nil
	}
	if len(i.installed) >= maxRoutes {
		return i.fail(r, "route_add", "limit")
	}
	err := i.add(i.name, r)
	if err == nil {
		i.installed[r] = true
		return nil
	}
	if !errors.Is(err, os.ErrExist) {
		return i.fail(r, "route_add", routeReason(err, "other"))
	}
	info, err := i.existing(r)
	if err != nil {
		return err
	}
	if info.iface == i.name {
		i.installed[r] = true
		i.plan.report(i.event(r, "reuse", "owned").on(info))
		return nil
	}
	// Never shadow a LAN, loopback, a physical default gateway or an unknown
	// route type by installing an entire set of more-specific routes.
	if !info.tunnel {
		return i.fail(r, "route_add", "already_exists", info)
	}
	if r.Bits() < 32 {
		if i.splits >= maxRouteSplits || len(i.plan.Routes)+i.splits >= maxRoutes {
			return i.fail(r, "route_add", "limit")
		}
		i.splits++
		i.plan.report(i.event(r, "split", "already_exists").on(info))
		left, right := splitPrefix(r)
		if err := i.install(left, false); err != nil {
			return err
		}
		return i.install(right, false)
	}
	ip := r.Addr()
	e := i.event(r, "skip", "other_tunnel").on(info)
	if !original || i.plan.Manual || e.Guarded || e.DNS || i.self == ip || slices.Contains(i.plan.Required, ip) || !slices.Contains(i.plan.Optional, ip) {
		return i.fail(r, "route_verify", "interface_mismatch", info)
	}
	if len(i.skipped) >= maxSkippedHosts {
		return i.fail(r, "route_add", "limit")
	}
	i.skipped[ip] = info.iface
	i.plan.report(e)
	return nil
}

// A successful add need not win the kernel's unscoped route lookup.
// A DNS host absorbed into a larger authorized prefix can still be pinned.
func (i *routeInstaller) verify(ctx context.Context, ip netip.Addr, pin bool) error {
	r := netip.PrefixFrom(ip, 32)
	actual, err := i.effective(ctx, ip)
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	if err != nil {
		return i.fail(r, "route_lookup", routeReason(err, "lookup_failed"))
	}
	if actual == "" {
		return i.fail(r, "route_lookup", "unreadable")
	}
	if actual != i.name {
		info := routeInfo{iface: actual}
		if i.lookup != nil {
			if v, err := i.lookup(ctx, ip); err == nil && v.iface == actual {
				info = v
			}
		}
		if pin && !i.installed[r] && i.plan.Contains(ip) {
			i.plan.report(i.event(r, "pin", "interface_mismatch").on(info))
			if err := i.install(r, false); err != nil {
				return err
			}
			return i.verify(ctx, ip, false)
		}
		return i.fail(r, "route_verify", "interface_mismatch", info)
	}
	if slices.Contains(i.plan.Guarded, ip) || slices.Contains(i.plan.DNS, ip) {
		i.plan.report(i.event(r, "verify", "verified").on(routeInfo{iface: actual}))
	}
	return nil
}

func (ops routeOps) apply(name string, self netip.Addr, plan Plan) (map[netip.Addr]string, error) {
	i := routeInstaller{routeOps: ops, name: name, self: self, plan: plan,
		installed: make(map[netip.Prefix]bool), skipped: make(map[netip.Addr]string)}
	for _, r := range plan.Routes {
		if err := i.install(r, true); err != nil {
			return nil, err
		}
	}
	if len(plan.Routes) == 0 {
		return nil, errors.New("当前 VPN 没有可访问的地址，请检查分流规则。")
	}
	if len(i.installed) == 0 {
		return nil, i.fail(plan.Routes[0], "route_add", "unavailable")
	}
	// Other clients may have reconfigured their interface during setup.
	for ip, owner := range i.skipped {
		r := netip.PrefixFrom(ip, 32)
		info, err := i.existing(r)
		if err != nil {
			return nil, err
		}
		if !info.tunnel || info.iface != owner {
			return nil, i.fail(r, "route_verify", "interface_mismatch", info)
		}
	}
	return i.skipped, i.checkTargets()
}

func (i *routeInstaller) checkTargets() error {
	// A gateway may publish hundreds of static names. Verify each distinct
	// target once, then recheck DNS and guarded hosts before enabling traffic.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second+min(45*time.Second, time.Duration(len(i.plan.Required))*40*time.Millisecond))
	defer cancel()
	for _, ip := range i.plan.Required {
		if slices.Contains(i.plan.Guarded, ip) || slices.Contains(i.plan.DNS, ip) {
			continue
		}
		if err := i.verify(ctx, ip, true); err != nil {
			return err
		}
	}
	for _, ip := range i.plan.DNS {
		if err := i.verify(ctx, ip, true); err != nil {
			return err
		}
	}
	for _, ip := range i.plan.Guarded {
		if err := i.verify(ctx, ip, false); err != nil {
			return err
		}
	}
	return nil
}

// A learned DNS grant requires a working route. Never grant it through an
// optional host handed to another tunnel during initial setup.
func (s *localLink) installHost(ip netip.Addr) error {
	r := netip.PrefixFrom(ip, 32)
	i := routeInstaller{routeOps: s.ops, name: s.Name, installed: make(map[netip.Prefix]bool)}
	// A pre-existing route may be used but must never be removed by us.
	var created bool
	i.add = func(name string, prefix netip.Prefix) error {
		err := s.ops.add(name, prefix)
		created = err == nil
		return err
	}
	if err := i.install(r, false); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := i.verify(ctx, ip, false); err != nil {
		if created {
			if cleanup := s.removeCreated(ip); cleanup != nil {
				// Latch the failure before notifying the asynchronous close path.
				s.broken = &RouteRollbackError{Err: errors.Join(err, cleanup)}
				s.fail(s.broken)
				return s.broken
			}
		}
		return err
	}
	if created {
		s.owned[ip] = true
	}
	return nil
}

func (s *localLink) RemoveRoute(ip netip.Addr) error {
	s.routeMu.Lock()
	defer s.routeMu.Unlock()
	if s.broken != nil {
		return s.broken
	}
	if !s.owned[ip] {
		return ErrRouteNotOwned
	}
	if err := s.removeCreated(ip); err != nil {
		return err
	}
	delete(s.owned, ip)
	return nil
}

// Called under routeMu only for routes created by this link. Check the
// current interface and exact prefix again before rollback or expiry.
func (s *localLink) removeCreated(ip netip.Addr) error {
	prefix := netip.PrefixFrom(ip, 32)
	i := routeInstaller{routeOps: s.ops, name: s.Name}
	info, err := i.existing(prefix)
	if err != nil {
		return err
	}
	if info.iface != s.Name {
		return i.fail(prefix, "route_verify", "interface_mismatch", info)
	}
	return s.remove(s.Name, prefix)
}
