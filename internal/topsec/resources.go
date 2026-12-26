package topsec

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
)

// FetchPortalResources reads the authenticated portal document. It may
// contain SSO material. Never log the body or use it for routing.
func (c *Client) FetchPortalResources(ctx context.Context) ([]byte, error) {
	if c.closed || c.session == "" || c.authEndpoint == nil || c.authHTTP == nil || c.authHTTP.Jar == nil {
		return nil, errors.New("TopSAP authenticated session required")
	}
	// The server may return the session in JSON instead of Set-Cookie.
	c.authHTTP.Jar.SetCookies(c.authEndpoint, []*http.Cookie{{Name: sessionCookie, Value: c.session, Path: "/", Secure: true}})
	for _, name := range []string{"pf_plugin_switch", "na_plugin_switch"} {
		c.authHTTP.Jar.SetCookies(c.authEndpoint, []*http.Cookie{{Name: name, Value: "yes", Path: "/", Secure: true}})
	}
	b, headers, err := c.authRequestWithHeaders(ctx, c.authEndpoint, "/vone/portal/res_list", nil)
	if err != nil {
		return nil, err
	}
	if len(headers.Values("X-sv-ret")) > 0 {
		if code, err := responseStatus(b, headers); err != nil || code != 0 {
			return nil, errors.New("TopSAP 门户资源请求未成功")
		}
	}
	return b, nil
}

// PortalResource describes an advertised portal item, not a tunnel route grant.
type PortalResource struct {
	Name     string `json:"name"`
	IP       string `json:"ip"`
	Mask     string `json:"mask"`
	Subnet   string `json:"subnet"`
	Domain   string `json:"domain"`
	Port     string `json:"port"`
	Protocol string `json:"protocol"`
	Module   string `json:"module"`
	Group    string `json:"group_name"`
	Show     string `json:"show"`
	URL      string `json:"url"`
	URLShow  string `json:"url_show"`
	SSO      string `json:"sso_switch"`
}

func ParsePortalResources(b []byte) ([]PortalResource, error) {
	if len(b) > 1<<20 {
		return nil, errors.New("TopSAP resource response too large")
	}
	b, err := normalizeObjectKeys(b)
	if err != nil {
		return nil, err
	}
	b = bytes.TrimSpace(b)
	if len(b) > 0 && b[0] == '{' {
		var doc struct {
			Ret  json.Number     `json:"Ret"`
			List json.RawMessage `json:"res_list"`
		}
		if json.Unmarshal(b, &doc) != nil || doc.Ret != "" && doc.Ret != "0" {
			return nil, errors.New("invalid TopSAP portal response")
		}
		b = doc.List
	}
	var items []PortalResource
	if json.Unmarshal(b, &items) != nil || items == nil {
		return nil, errors.New("invalid TopSAP portal resource list")
	}
	return items, nil
}
