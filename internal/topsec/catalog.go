package topsec

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"unicode"

	"uneasyconnect/internal/easyconnect"
	"uneasyconnect/internal/resourceinfo"
)

// ResourceCatalog reads the portal snapshot. Route ACLs are deliberately
// separate: they also contain deny rules, exclusions and routing sentinels.
func (c *Client) ResourceCatalog(ctx context.Context) ([]resourceinfo.Entry, error) {
	if c.closed || c.session == "" {
		return nil, errors.New("请先登录 TopSAP")
	}
	var login struct {
		List json.RawMessage `json:"res_list"`
	}
	if len(c.loginInfo) > 0 && json.Unmarshal(c.loginInfo, &login) != nil {
		return nil, errors.New("无法读取 TopSAP 登录响应中的资源信息")
	}
	raw := login.List
	if len(raw) == 0 || string(raw) == "null" {
		var err error
		raw, err = c.FetchPortalResources(ctx)
		if err != nil {
			return nil, err
		}
	}
	items, err := ParsePortalResources(raw)
	if err != nil {
		return nil, err
	}
	entries := make([]resourceinfo.Entry, 0, len(items))
	for _, item := range items {
		// Match the portal's visibility rules, including hidden VA records.
		if strings.EqualFold(item.Show, "no") || strings.EqualFold(item.Module, "va") {
			continue
		}
		entries = append(entries, item.entry())
	}
	return entries, nil
}

func portalLabel(s string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return ' '
		}
		return r
	}, s))
}

func (p PortalResource) entry() resourceinfo.Entry {
	e := resourceinfo.Entry{
		Name: portalLabel(p.Name), Group: portalLabel(p.Group), Type: strings.ToUpper(portalLabel(p.Module)),
		Protocol: strings.ToUpper(portalLabel(p.Protocol)), Port: portalLabel(p.Port),
	}
	if e.Name == "" {
		e.Name = "未命名资源"
	}
	switch e.Group {
	case "default", "defaultGroup":
		e.Group = "默认组"
	case "":
		e.Group = "未分组"
	}
	switch e.Type {
	case "NA":
		if strings.EqualFold(p.SSO, "yes") {
			e.Reason = "需要门户单点登录"
		}
	case "WV":
		e.Reason = "需要 WebVPN 门户"
	case "CIFS":
		e.Reason = "需要门户文件服务"
	case "PF":
		e.Reason = "需要端口转发插件"
	default:
		if e.Type == "" {
			e.Type = "其他"
		}
		e.Reason = "暂不支持该资源类型"
	}
	if strings.EqualFold(p.URLShow, "no") {
		return e
	}

	// Only an explicit NA URL can be opened directly. Never guess a scheme
	// from a port, follow portal rewrites, or replay SSO data.
	if u := resourceinfo.WebURL(p.URL); u != nil && e.Type == "NA" {
		e.Address = u.Hostname()
		if e.Protocol == "" {
			e.Protocol = strings.ToUpper(u.Scheme)
		}
		if e.Port == "" {
			e.Port = u.Port()
		}
		if e.Reason == "" {
			e.BrowserURL = u.String()
		}
		return e
	}
	e.Address = p.destinations()
	if e.Address == "" && e.Reason == "" {
		e.Reason = "没有可显示的地址"
	}
	return e
}

func (p PortalResource) destinations() string {
	var hosts []string
	seen := make(map[string]bool)
	add := func(s string) {
		if !seen[s] {
			seen[s] = true
			hosts = append(hosts, s)
		}
	}
	for _, raw := range []string{p.Domain, p.IP, p.Subnet} {
		for _, value := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ';' }) {
			value = strings.TrimSpace(value)
			if ip, err := netip.ParseAddr(value); err == nil {
				if prefix, err := ipv4MaskPrefix(value, p.Mask); err == nil && prefix.Bits() < 32 {
					add(prefix.String())
				} else {
					add(ip.String())
				}
			} else if prefix, err := netip.ParsePrefix(value); err == nil {
				add(prefix.Masked().String())
			} else if ip, mask, ok := strings.Cut(value, "/"); ok {
				if prefix, err := ipv4MaskPrefix(ip, mask); err == nil {
					add(prefix.String())
				}
			} else if _, err := easyconnect.NormalizeHost(strings.TrimPrefix(value, "*.")); err == nil {
				add(value)
			}
		}
	}
	return strings.Join(hosts, "; ")
}
