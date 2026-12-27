package atrust

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	ref "uneasyconnect/internal/atrustref/client/atrust"
	"uneasyconnect/internal/atrustref/client/atrust/auth"
	"uneasyconnect/internal/diagnostic"
	"uneasyconnect/internal/easyconnect"
)

// verifiedSPAPolicy is the output from the controller's standalone
// /passport/v1/public/spaConfig verifier. Do not populate this from
// appList, authConfig, local caches or unverified decrypted JSON.
type verifiedSPAPolicy struct {
	session          *auth.Session
	proxyAddresses   []string
	tpResources      []spaResource
	periodTimeSecs   int64
	durationTimeSecs int64
}

type spaResource struct {
	model                          string
	dnsProxy, enableLan, enableWan bool
	lan, wan                       []string
	domain                         string
	subAddress                     []string
	tpWebAlias                     []string
}

// The desktop resource database associates proxies with the controller
// only when it has a usable TP domain. Bare names do not authorize dials.
func (p verifiedSPAPolicy) hasResourceDomain() bool {
	valid := func(domain string) bool {
		_, err := easyconnect.NormalizeHost(strings.TrimPrefix(strings.TrimSpace(domain), "*."))
		return err == nil
	}
	for _, r := range p.tpResources {
		if r.model == "WEB" || r.model == "TP-WEB-7" {
			if _, ok := webEndpointFor(r.domain); ok {
				return true
			}
		}
		if valid(r.domain) || slices.ContainsFunc(r.subAddress, valid) || slices.ContainsFunc(r.tpWebAlias, valid) {
			return true
		}
	}
	return false
}

const (
	defaultSPAInterval = time.Minute
	defaultSPAOpenTime = 3 * time.Minute
)

type spaKnockPlan struct {
	webGroups             map[string]ref.NodeGroup
	webLoaded             bool
	proxyOrder, nodeOrder []string
	webApps, tpApps       []spaWebApp
	proxies               []string // UDP only. Never publish to the tunnel dialer.
	resourceBound         bool
	interval              time.Duration
	openTime              time.Duration
	timer                 *time.Timer
	lastKnock             time.Time
	lastKnockUnixNano     int64
}

// The desktop controller updates the two times together, independently of
// the proxy list. xtunnel then checks each range before converting to time.
func (p *spaKnockPlan) setTiming(period, open int64) {
	if period <= 0 || open <= 0 {
		if p.interval == 0 {
			p.interval, p.openTime = defaultSPAInterval, defaultSPAOpenTime
		}
		return
	}
	p.interval, p.openTime = defaultSPAInterval, defaultSPAOpenTime
	if period >= 30 && period <= 1200 {
		p.interval = time.Duration(period) * time.Second
	}
	if open >= 90 && open <= 3600 {
		p.openTime = time.Duration(open) * time.Second
	}
}

func (p *spaKnockPlan) periodicProxies(tunnel bool) []string {
	// Desktop xtunnel reads the signed snapshot directly. A web-only
	// session has no tunnel and uses only domain-associated proxies.
	if !tunnel && !p.resourceBound {
		return nil
	}
	return p.proxies
}

// On macOS the monotonic clock can pause during sleep. Only catch up
// when a full period has elapsed and the timer missed that wall time.
func (p *spaKnockPlan) missedKnock(now time.Time) bool {
	if p.lastKnock.IsZero() {
		return false
	}
	wall := time.Duration(now.UnixNano() - p.lastKnockUnixNano)
	return wall >= p.interval && wall-now.Sub(p.lastKnock) > 5*time.Second
}

// The caller holds sessionMu.
func (c *Client) stopSPA() {
	c.spaWeb.clear()
	if c.spaPlan.timer != nil {
		c.spaPlan.timer.Stop()
	}
	c.spaPlan = spaKnockPlan{}
}

// The caller must serialize installation with refresh and logout using
// sessionMu. A bad address must not hide other valid changes. Only an
// explicit empty list can withdraw all proxies.
func (c *Client) applyVerifiedSPAPolicy(policy verifiedSPAPolicy) error {
	if c.closed || c.session == nil || policy.session != c.session || !c.d.SPAEnabled() || !c.d.verifiedGateway() {
		return errors.New("SPA 策略与当前会话不匹配")
	}
	if _, err := c.session.Snapshot(); err != nil {
		c.invalidateSession()
		return err
	}
	if policy.proxyAddresses == nil {
		return errors.New("SPA 策略缺少代理地址列表")
	}
	proxies := make([]string, 0, len(policy.proxyAddresses))
	for _, raw := range policy.proxyAddresses {
		address := ref.SPAProxyAddress(raw)
		if !validSPAEndpoint(address, c.d.validSPAHostIP) {
			continue
		}
		proxies = append(proxies, address)
	}
	if len(proxies) == 0 && len(policy.proxyAddresses) != 0 {
		return errors.New("SPA 策略代理地址无效")
	}
	c.spaPlan.proxyOrder = slices.Clone(proxies)
	c.spaPlan.setTPApps(policy.tpResources)
	slices.Sort(proxies)
	proxies = slices.Compact(proxies)
	c.spaPlan.setTiming(policy.periodTimeSecs, policy.durationTimeSecs)
	c.spaPlan.proxies = proxies
	c.spaPlan.resourceBound = len(proxies) != 0 && policy.hasResourceDomain()
	return nil
}

// syncSPAPolicy fetches and applies the controller's standalone encrypted SPA
// policy. The caller must hold sessionMu.
func (c *Client) syncSPAPolicy(ctx context.Context, refresh bool) error {
	if c.closed || c.session == nil {
		return errors.New("not authenticated")
	}
	// A preceding resource response may already have revoked the SID.
	// A public policy request must not replace a revoked login session.
	if _, err := c.session.Snapshot(); err != nil {
		c.invalidateSession()
		return err
	}
	timeout := 5 * time.Second
	if c.opts.Timeout > 0 {
		timeout = min(timeout, c.opts.Timeout)
	}
	if deadline, ok := ctx.Deadline(); ok {
		timeout = min(timeout, time.Until(deadline)/2)
	}
	if timeout <= 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		return context.DeadlineExceeded
	}
	fetch, cancel := context.WithTimeout(ctx, timeout)
	policy, err := c.session.SPAConfig(fetch, refresh)
	cancel()
	if errors.Is(err, auth.ErrSessionInvalid) {
		c.invalidateSession()
		return err
	}
	// Any HTTP response, including a rejected policy, can rotate or revoke sid.
	snapshot, snapshotErr := c.session.Snapshot()
	if snapshotErr != nil {
		c.invalidateSession()
		return snapshotErr
	}
	if c.core != nil {
		c.core.UpdateSession(snapshot.SID, c.session.TunnelKey())
	}
	if err != nil {
		diagnostic.Printf(ctx, "atrust.spa policy_sync=%s refresh=%t proxies=%d interval_s=%d",
			diagnostic.Result(err), refresh, len(c.spaPlan.proxies), int(c.spaPlan.interval/time.Second))
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if policy == nil {
		diagnostic.Printf(ctx, "atrust.spa policy_sync=ignored refresh=%t proxies=%d interval_s=%d",
			refresh, len(c.spaPlan.proxies), int(c.spaPlan.interval/time.Second))
		return nil
	}
	if !policy.BelongsTo(c.session) {
		err = errors.New("SPA 策略与当前会话不匹配")
		diagnostic.Printf(ctx, "atrust.spa policy_sync=%s refresh=%t proxies=%d interval_s=%d",
			diagnostic.Result(err), refresh, len(c.spaPlan.proxies), int(c.spaPlan.interval/time.Second))
		return err
	}
	resources := make([]spaResource, len(policy.TPResources))
	for i, item := range policy.TPResources {
		resources[i] = spaResource{
			model: item.AccessModel, dnsProxy: item.EnableDNSProxy,
			enableLan: item.EnableLan, enableWan: item.EnableWan, lan: item.LAN, wan: item.WAN,
			domain:     item.Domain,
			subAddress: item.SubAddress,
			tpWebAlias: item.TPWebAlias,
		}
	}
	err = c.applyVerifiedSPAPolicy(verifiedSPAPolicy{
		session:          c.session,
		proxyAddresses:   policy.ProxyAddresses,
		tpResources:      resources,
		periodTimeSecs:   policy.PeriodTimeSecs,
		durationTimeSecs: policy.DurationTimeSecs,
	})
	diagnostic.Printf(ctx, "atrust.spa policy_sync=%s refresh=%t proxies=%d interval_s=%d",
		diagnostic.Result(err), refresh, len(c.spaPlan.proxies), int(c.spaPlan.interval/time.Second))
	return err
}

// restartSPAKnocks starts with an immediate round, then counts from the end
// of that round. Replacing the timer also invalidates a simultaneously due
// tick from the previous configuration. The caller holds sessionMu.
func (c *Client) restartSPAKnocks(ctx context.Context) error {
	p := &c.spaPlan
	if _, err := c.session.Snapshot(); err != nil {
		c.invalidateSession()
		return err
	}
	if p.timer != nil {
		p.timer.Stop()
	}
	if p.interval == 0 {
		p.setTiming(0, 0)
	}
	if err := c.knockRound(ctx); err != nil {
		return err
	}
	p.timer = time.NewTimer(p.interval)
	c.updateSPAWeb(ctx)
	if err := ctx.Err(); err != nil {
		c.stopSPA()
		return err
	}
	return nil
}

func (c *Client) knockRound(ctx context.Context) error {
	round, cancel := context.WithTimeout(ctx, c.opts.Timeout)
	c.periodicSPA(round)
	cancel()
	if err := ctx.Err(); err != nil {
		c.stopSPA()
		return err
	}
	now := time.Now()
	c.spaPlan.lastKnock = now
	c.spaPlan.lastKnockUnixNano = now.UnixNano()
	return nil
}

// SPATicks never arms a timer. Only an online session has a schedule.
func (c *Client) SPATicks() <-chan time.Time {
	c.sessionMu.Lock()
	defer c.sessionMu.Unlock()
	if c.spaPlan.timer == nil {
		return nil
	}
	return c.spaPlan.timer.C
}

// KnockSPA handles one scheduled UDP round without refreshing the SID.
func (c *Client) KnockSPA(ctx context.Context, tick <-chan time.Time) {
	c.sessionMu.Lock()
	defer c.sessionMu.Unlock()
	p := &c.spaPlan
	if p.timer == nil || p.timer.C != tick {
		return
	}
	if ctx.Err() != nil {
		c.stopSPA()
		return
	}
	if _, err := c.session.Snapshot(); err != nil {
		c.invalidateSession()
		return
	}
	if c.knockRound(ctx) == nil {
		p.timer.Reset(p.interval)
	}
}
