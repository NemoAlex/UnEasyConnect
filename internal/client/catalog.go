package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"uneasyconnect/internal/atrust"
	diag "uneasyconnect/internal/diagnostic"
	"uneasyconnect/internal/protocol"
	"uneasyconnect/internal/resourceinfo"
)

func queryResources(ctx context.Context, cfg *Config, c vpnClient, out io.Writer) error {
	provider, ok := c.(interface {
		ResourceCatalog(context.Context) ([]resourceinfo.Entry, error)
	})
	if !ok {
		return errors.New("当前协议不支持查询资源目录")
	}
	items, err := provider.ResourceCatalog(ctx)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(resourceinfo.Filter(items, cfg.resourceSearch))
}

func runWeb(ctx context.Context, cfg *Config, c vpnClient, out io.Writer, ready func()) error {
	ac, ok := c.(*atrust.Client)
	if !ok {
		return errors.New("网页应用仅适用于 aTrust")
	}
	apps, entries, err := ac.Applications()
	if err != nil {
		return err
	}
	if cfg.Mode == "apps" {
		return json.NewEncoder(out).Encode(apps)
	}
	if !slices.ContainsFunc(entries, func(e resourceinfo.Entry) bool {
		return (e.Type == "WEB" || e.Type == "TP-WEB-7") && e.BrowserURL != ""
	}) {
		return errors.New("VPN 服务器没有可用的 HTTPS 网页应用")
	}
	if err := ac.StartOnline(ctx); err != nil {
		return err
	}
	showWebApps(cfg, entries, out, true)
	fmt.Fprintln(out, "网页应用会话已连接，未启动 TUN 或 SOCKS5。浏览器可能需要单独登录。")
	ready()
	keepalive := newKeepaliveTimer(c)
	defer keepalive.stop()

	return waitOnline(ctx, io.Discard, &keepalive, onlineEvents{})
}

func reportResources(ctx context.Context, cfg *Config, c vpnClient, tunnel *protocol.Tunnel, out io.Writer) {
	if cfg.session != nil && cfg.session.manager.OnResources != nil {
		if tc, ok := c.(*topsecCLI); ok {
			// The optional portal is independent of the connected data channel.
			// Do not query it for regular CLI connections or retry the login on failure.
			query, cancel := context.WithTimeout(ctx, 3*time.Second)
			items, queryErr := tc.ResourceCatalog(query)
			cancel()
			diag.Printf(ctx, "topsec.resources count=%d result=%s", len(items), diag.Result(queryErr))
			if queryErr != nil {
				fmt.Fprintln(out, "TopSAP 门户资源列表读取失败，VPN 连接不受影响。")
			} else {
				tunnel.ResourceInfo = items
			}
		}
		if tunnel.ResourceInfo != nil {
			cfg.session.manager.OnResources(cfg.profilePath, tunnel.ResourceInfo)
		}
	}
}

func showWebApps(cfg *Config, entries []resourceinfo.Entry, out io.Writer, webOnly bool) int {
	var links []resourceinfo.Entry
	for _, e := range entries {
		if (e.Type == "WEB" || e.Type == "TP-WEB-7") && e.BrowserURL != "" {
			links = append(links, e)
		}
	}
	if cfg.session != nil && (cfg.session.manager.OnResources != nil || cfg.session.manager.OnWebApps != nil) {
		m := cfg.session.manager
		if webOnly && m.OnResources != nil {
			m.OnResources(cfg.profilePath, links)
		}
		if m.OnWebApps != nil {
			apps := make([]WebApplication, 0, len(links))
			for _, e := range links {
				apps = append(apps, WebApplication{e.Name, e.BrowserURL})
			}
			m.OnWebApps(cfg.profilePath, apps)
		}
	} else if webOnly {
		for _, e := range links {
			fmt.Fprintf(out, "%s  %s\n", e.Name, e.BrowserURL)
		}
	} else if len(links) > 0 {
		fmt.Fprintf(out, "VPN 服务器下发了 %d 个 HTTPS 应用，可通过 debug apps 查看。\n", len(links))
	}
	return len(links)
}
