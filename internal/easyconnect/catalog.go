package easyconnect

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode"

	"uneasyconnect/internal/resourceinfo"
)

type resourceGroup struct {
	ID   string `xml:"id,attr"`
	Name string `xml:"name,attr"`
}

// ResourceCatalog is an explicit read-only query for CLI users, including
// users with WebVPN-only resources who cannot establish an L3 tunnel.
func (c *Client) ResourceCatalog(ctx context.Context) ([]resourceinfo.Entry, error) {
	if !validSession(c.session) {
		return nil, errors.New("请先登录 EasyConnect")
	}
	b, err := c.requestRaw(ctx, http.MethodGet, "/por/rclist.csp", nil)
	if err != nil {
		return nil, err
	}
	if expiredSessionReply(b) {
		return nil, errRejectedSession
	}
	doc, err := readResourceDocument(b)
	if err != nil {
		return nil, err
	}
	// Listing remains useful when this client cannot apply the policy.
	// A diagnostic failure must never be interpreted as an authorization.
	p, _ := compilePolicy(ctx, b, doc)
	return catalog(doc, p), nil
}

func displayValue(s string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return ' '
		}
		return r
	}, s))
}

// Only display destinations. Portal links can include embedded credentials,
// redirect targets and single-use parameters.
func displayHosts(raw string) string {
	var hosts []string
	var tail resourceTail
	for v := range strings.SplitSeq(raw, ";") {
		v = displayValue(v)
		if v == "" || tail.ambiguous(v) {
			continue
		}
		if strings.Contains(v, "://") {
			u, err := url.Parse(v)
			if err != nil || u.Host == "" {
				continue
			}
			v = u.Host
		} else {
			if i := strings.IndexAny(v, "?#"); i >= 0 {
				v = v[:i]
			}
			if strings.Contains(v, "@") {
				continue
			}
			if host, suffix, ok := strings.Cut(v, "/"); ok {
				if _, err := strconv.ParseUint(suffix, 10, 8); err != nil {
					v = host
				}
			}
		}
		if v != "" {
			hosts = append(hosts, strings.TrimSuffix(v, ":"))
		}
	}
	return strings.Join(hosts, "; ")
}

func catalog(doc resourceDocument, p *ResourcePolicy) []resourceinfo.Entry {
	groups := map[string]string{}
	for _, g := range doc.Groups {
		groups[g.ID] = displayValue(g.Name)
	}
	entries := make([]resourceinfo.Entry, 0, len(doc.Records))
	types := map[string]string{"0": "WebVPN", "1": "TCP", "2": "L3"}
	protos := map[string]string{"0": "TCP", "1": "UDP", "2": "ICMP"}
	for i, r := range doc.Records {
		attr, _ := strconv.ParseUint(r.Attr, 10, 64)
		// Follow the portal's hide flag and special service IDs in display only.
		if attr&1 != 0 || r.ID == "-100" || r.ID == "-98" || r.ID == "-97" {
			continue
		}
		item := resourceinfo.Entry{
			Name: displayValue(r.Name), Group: groups[r.Group], Type: types[r.Type],
			Protocol: protos[r.Proto], Address: displayHosts(r.Host),
			Port: displayValue(r.Port), Service: displayValue(r.Service),
		}
		if item.Group == "" {
			item.Group = "未分组"
		}
		if item.Name == "" {
			item.Name = "未命名资源"
		}
		switch {
		case item.Type == "":
			item.Type = "其他"
			item.Reason = "暂不支持该资源类型"
		case r.Type == "0":
			item.Reason = "需要 WebVPN 门户"
		case p == nil:
			item.Reason = "资源规则无效或暂不支持"
		case p.excluded[r.ID]:
			item.Reason = "网关策略已排除"
		case r.Proto != "" && r.Proto != "-1" && item.Protocol == "":
			item.Reason = "暂不支持该协议"
		case !p.included[i]:
			item.Reason = "没有可用的 IPv4 规则"
		}
		entries = append(entries, item)
	}
	return entries
}
