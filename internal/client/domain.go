package client

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"slices"

	"uneasyconnect/internal/atrust"
)

// DomainState belongs to one ready session. Only display labels cross the UI boundary.
type DomainState struct {
	Labels               []string
	Current              int
	ReadOnly             bool
	Remember             bool
	ids                  []string
	path, server, method string
	revision             [32]byte
}

type DomainSwitch struct {
	from   *DomainState
	target int
}

func (d *DomainSwitch) Previous() *DomainSwitch {
	return &DomainSwitch{from: d.from, target: d.from.Current}
}

func (d *DomainSwitch) Label() string { return d.from.Labels[d.target] }

func (d *DomainState) Select(index int) (*DomainSwitch, error) {
	if d.ReadOnly || index < 0 || index >= len(d.ids) || index == d.Current {
		return nil, errors.New("无法切换到该认证域")
	}
	return &DomainSwitch{from: d, target: index}, nil
}

func (m *Manager) CheckDomainSwitch(path string, change *DomainSwitch) error {
	d := change.from
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if path != d.path || sha256.Sum256(data) != d.revision {
		return errors.New("配置已修改，请重新连接后再切换认证域")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.sessions[path]
	if s == nil || s.domains != d {
		return errors.New("连接状态已变化，请重新选择认证域")
	}
	if s.hub != nil && len(s.hub.members) > 1 {
		return errors.New("其他连接正在共用统一 SOCKS5 网关，当前入口已绑定认证域。请先断开其他统一网关连接。")
	}
	return nil
}

func (cfg *Config) setDomainSwitch(change *DomainSwitch) error {
	d := change.from
	if cfg.profilePath != d.path || cfg.revision != d.revision || cfg.Server != d.server || cfg.ATrustMethod != d.method || !cfg.fixedDomainSource() {
		return errors.New("配置已修改，请重新连接")
	}
	cfg.ATrustDomain = d.ids[change.target]
	cfg.domainPinned = true
	cfg.session.change = change
	cfg.session.rememberDomain = d.Remember
	return nil
}

// Delay a replacement until the target is usable, including unified identity checks.
func (cfg *Config) domainReady(ctx context.Context, ac *atrust.Client, out io.Writer, reconnecting bool, ready func()) func() {
	s := cfg.session
	switching := s != nil && s.change != nil
	if s != nil && !switching && !reconnecting {
		s.rememberDomain = cfg.fixedDomainSource() && (!ac.AllowRememberDomain || ac.RememberChoice())
	}
	save := ac.ShouldRememberDomain()
	if switching {
		// Restoring the previous domain must not rewrite the original selection.
		save = s.rememberDomain && s.change.target != s.change.from.Current && cfg.ATrustDomain != ""
	}
	save = save && !reconnecting && !ac.ReusedLogin()
	if save && !switching && cfg.unified == nil && ctx.Err() == nil {
		cfg.saveLoginDomain(out)
		save = false
	}
	return func() {
		if ctx.Err() != nil {
			return
		}
		if save {
			cfg.saveLoginDomain(out)
		}
		if s != nil && s.manager.OnDomains != nil {
			d := cfg.domainState(ac)
			s.manager.mu.Lock()
			s.domains = d
			s.manager.mu.Unlock()
			s.manager.OnDomains(s.label, d)
		}
		ready()
	}
}

func (cfg *Config) domainState(ac *atrust.Client) *DomainState {
	if ac.ReusedLogin() || len(ac.Domains()) < 2 {
		return nil
	}
	d := &DomainState{
		path: cfg.profilePath, server: cfg.Server, method: cfg.ATrustMethod,
		revision: cfg.revision, ReadOnly: !cfg.fixedDomainSource(), Remember: cfg.session.rememberDomain,
	}
	for _, option := range ac.Domains() {
		d.ids = append(d.ids, option.ID)
		d.Labels = append(d.Labels, option.Label)
	}
	d.Current = slices.Index(d.ids, cfg.ATrustDomain)
	if d.Current < 0 {
		return nil
	}
	return d
}
