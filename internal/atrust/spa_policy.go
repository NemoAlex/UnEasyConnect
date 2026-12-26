package atrust

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	ref "uneasyconnect/internal/atrustref/client/atrust"
	"uneasyconnect/internal/atrustref/client/atrust/auth"
	"uneasyconnect/internal/easyconnect"
)

// verifiedSPAPolicy is the output required from the controller's independent
// verifier. No production verifier is available yet. Do not populate this
// from appList, decrypted JSON alone, local caches or an authConfig signature.
type verifiedSPAPolicy struct {
	session          *auth.Session
	proxyAddresses   []string
	tpResources      []spaResource
	periodTimeSecs   int64
	durationTimeSecs int64
}

type spaResource struct {
	domain     string
	subAddress []string
	tpWebAlias []string
}

// The desktop resource database associates proxies with the controller
// only when it has a usable TP domain. Resource names are never UDP targets.
func (p verifiedSPAPolicy) hasResourceDomain() bool {
	valid := func(domain string) bool {
		_, err := easyconnect.NormalizeHost(strings.TrimPrefix(strings.TrimSpace(domain), "*."))
		return err == nil
	}
	for _, r := range p.tpResources {
		if valid(r.domain) || slices.ContainsFunc(r.subAddress, valid) || slices.ContainsFunc(r.tpWebAlias, valid) {
			return true
		}
	}
	return false
}

// Apply desktop defaults before comparing the two times. Keep the mobile
// client's ordering check, but use the desktop heartbeat on a conflict.
func (p verifiedSPAPolicy) knockInterval() time.Duration {
	open := p.durationTimeSecs
	if open < 90 || open > 3600 {
		open = 180
	}
	period := p.periodTimeSecs
	if period < 30 || period > 1200 || period >= open || period == 60 {
		return 0 // Share the one-minute session heartbeat.
	}
	return time.Duration(period) * time.Second
}

type spaKnockPlan struct {
	proxies       []string // UDP only. Never publish to the tunnel dialer.
	resourceBound bool
	interval      time.Duration
	timer         *time.Timer
}

func (p *spaKnockPlan) periodicProxies(tunnel bool) []string {
	// Desktop xtunnel reads the signed snapshot directly. A web-only
	// session has no tunnel and uses only domain-associated proxies.
	if !tunnel && !p.resourceBound {
		return nil
	}
	return p.proxies
}

func (p *spaKnockPlan) stop() {
	if p.timer != nil {
		p.timer.Stop()
	}
	*p = spaKnockPlan{}
}

// The caller must serialize installation with refresh and logout using
// sessionMu. Reject the whole update if any proxy is malformed.
func (c *Client) applyVerifiedSPAPolicy(policy verifiedSPAPolicy) error {
	if c.closed || c.session == nil || policy.session != c.session || !c.d.SPAEnabled() || !c.d.verifiedGateway() {
		return errors.New("SPA 策略与当前会话不匹配")
	}
	if _, err := c.session.Snapshot(); err != nil {
		c.spaPlan.stop()
		return err
	}
	if policy.proxyAddresses == nil {
		return errors.New("SPA 策略缺少代理地址列表")
	}
	proxies := make([]string, 0, len(policy.proxyAddresses))
	for _, raw := range policy.proxyAddresses {
		address := ref.SPAProxyAddress(raw)
		if !c.d.validSPAEndpoint(address) {
			return errors.New("SPA 策略代理地址无效")
		}
		proxies = append(proxies, address)
	}
	slices.Sort(proxies)
	proxies = slices.Compact(proxies)
	interval := policy.knockInterval()
	// A periodic resource refresh must not keep postponing the next knock.
	if c.spaPlan.interval != interval {
		c.spaPlan.stop()
		c.spaPlan.interval = interval
	}
	c.spaPlan.proxies = proxies
	c.spaPlan.resourceBound = len(proxies) != 0 && policy.hasResourceDomain()
	return nil
}

// SPATicks is polled by the online session loop. Probes and login-only
// commands never arm the timer. A nil channel disables the extra select case.
func (c *Client) SPATicks() <-chan time.Time {
	c.sessionMu.Lock()
	defer c.sessionMu.Unlock()
	p := &c.spaPlan
	if p.interval == 0 {
		return nil
	}
	if p.timer == nil {
		p.timer = time.NewTimer(p.interval)
	}
	return p.timer.C
}

// KnockSPA handles one scheduled UDP round without refreshing the SID.
func (c *Client) KnockSPA(ctx context.Context, tick <-chan time.Time) {
	c.sessionMu.Lock()
	defer c.sessionMu.Unlock()
	p := &c.spaPlan
	if p.timer == nil || p.timer.C != tick || ctx.Err() != nil {
		return
	}
	if _, err := c.session.Snapshot(); err != nil {
		p.stop()
		return
	}
	ctx, cancel := context.WithTimeout(ctx, c.opts.Timeout)
	defer cancel()
	c.periodicSPA(ctx)
	p.timer.Reset(p.interval)
}
