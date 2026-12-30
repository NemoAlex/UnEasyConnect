package atrust

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strconv"
	"strings"

	ref "uneasyconnect/internal/atrustref/client/atrust"
	"uneasyconnect/internal/resourceinfo"
)

// Application is the stable debug apps output. The resource view is kept
// separate so address rules never become part of that command's JSON.
type Application struct {
	Name      string `json:"name"`
	Model     string `json:"accessModel"`
	Extension string `json:"extendModel,omitempty"`
	Address   string `json:"accessAddress,omitempty"`
}

type appAddress struct {
	Host, Protocol, Port string
	IP                   []string
}

type appGroup struct {
	Name, GroupName, AppGroupName string
	Apps                          []struct {
		Application
		AddressList, ExcludeAddressList []appAddress
	}
}

func (c *Client) Applications() ([]Application, []resourceinfo.Entry, error) {
	c.sessionMu.Lock()
	defer c.sessionMu.Unlock()
	if c.closed || c.login.SID == "" || c.session == nil {
		return nil, nil, errors.New("not authenticated")
	}
	raw, err := c.session.ClientResource()
	if err != nil {
		return nil, nil, err
	}
	if c.spaWeb != nil && c.d.verifiedGateway() {
		groups, _ := ref.SPANodeGroups(raw, c.host)
		c.spaPlan.setWebApps(raw, groups)
	}
	return parseApplications(raw)
}

// ResourceCatalog queries only the application list. Connected tunnels reuse
// the initial clientResource response instead of repeating its login action.
func (c *Client) ResourceCatalog(ctx context.Context) ([]resourceinfo.Entry, error) {
	c.sessionMu.Lock()
	defer c.sessionMu.Unlock()
	if c.closed || c.login.SID == "" || c.session == nil {
		return nil, errors.New("not authenticated")
	}
	raw, err := c.session.RefreshAppList(ctx)
	if err != nil {
		return nil, err
	}
	_, entries, err := parseApplications(raw)
	return entries, err
}

func parseApplications(raw []byte) ([]Application, []resourceinfo.Entry, error) {
	var r struct {
		Code int
		Data struct {
			AppList struct {
				Code int
				Data struct{ AppInfo []appGroup }
			}
		}
	}
	if err := json.Unmarshal(raw, &r); err != nil || r.Code != 0 || r.Data.AppList.Code != 0 || r.Data.AppList.Data.AppInfo == nil {
		return nil, nil, errors.New("aTrust 未返回有效应用列表")
	}
	apps := []Application{}
	entries := []resourceinfo.Entry{}
	for _, group := range r.Data.AppList.Data.AppInfo {
		label := "未分组"
		for _, name := range []string{group.Name, group.GroupName, group.AppGroupName} {
			if name = strings.TrimSpace(displayLabel(name)); name != "" {
				label = name
				break
			}
		}
		for _, item := range group.Apps {
			app := item.Application
			app.Name = strings.TrimSpace(displayLabel(app.Name))
			base := resourceinfo.Entry{Name: app.Name, Group: label, Type: displayLabel(app.Model), Service: displayLabel(app.Extension)}
			if base.Name == "" {
				base.Name = "未命名资源"
			}
			first := len(entries)
			switch app.Model {
			case "WEB", "TP-WEB-7":
				webResource(&base, app.Address)
			case "L3VPN":
				for _, address := range item.AddressList {
					entries = append(entries, address.resource(base))
				}
				for _, address := range item.ExcludeAddressList {
					excluded := address.resource(base)
					excluded.Reason = "VPN 服务器策略已排除"
					entries = append(entries, excluded)
				}
				if len(item.AddressList)+len(item.ExcludeAddressList) == 0 {
					base.Reason = "没有可用的地址规则"
				}
			default:
				if base.Type == "" {
					base.Type = "其他"
				}
				base.Reason = "暂不支持该接入类型"
			}
			if len(entries) == first {
				entries = append(entries, base)
			}
			app.Address = base.BrowserURL
			apps = append(apps, app)
		}
	}
	return apps, entries, nil
}

func webResource(entry *resourceinfo.Entry, raw string) {
	u := resourceinfo.WebURL(raw)
	if u == nil || u.Scheme != "https" {
		entry.Reason = "没有可直接打开的 HTTPS 链接"
		return
	}
	entry.Address, entry.Protocol, entry.Port = u.Hostname(), "HTTPS", u.Port()
	entry.BrowserURL = u.String()
}

func (a appAddress) resource(entry resourceinfo.Entry) resourceinfo.Entry {
	entry.Protocol = strings.ToUpper(displayLabel(a.Protocol))
	entry.Port = displayLabel(a.Port)
	switch a.Protocol {
	case "icmp":
		entry.Port = ""
	case "tcp", "udp", "all":
		lo, hi, span := strings.Cut(a.Port, "-")
		minPort, firstErr := strconv.ParseUint(lo, 10, 16)
		maxPort, lastErr := strconv.ParseUint(hi, 10, 16)
		if firstErr != nil || span && (lastErr != nil || minPort > maxPort) {
			entry.Reason = "端口规则无效"
		}
	default:
		entry.Reason = "暂不支持该协议"
	}
	host := strings.TrimSpace(displayLabel(a.Host))
	_, prefixErr := netip.ParsePrefix(host)
	if host == "" || strings.ContainsAny(host, "@?#\\") || strings.Contains(host, "/") && prefixErr != nil {
		entry.Reason = "地址规则无效"
		return entry
	}
	hosts := []string{host}
	for _, raw := range a.IP {
		if ip, err := netip.ParseAddr(raw); err == nil && ip.Is4() && raw != host {
			hosts = append(hosts, ip.String())
		}
	}
	entry.Address = strings.Join(hosts, "; ")
	return entry
}
