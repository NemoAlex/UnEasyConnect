package client

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"uneasyconnect/internal/protocol"
	"uneasyconnect/internal/systemtun"
)

// NetworkRuleError directs the desktop editor to the routing or DNS pane.
type NetworkRuleError struct{ error }

func (c *profileValidator) applyNetworkRules(raw Profile, diagnostic string) error {
	if c.Protocol == "ssh" {
		return c.applySSHNetwork(raw, diagnostic)
	}
	// Keep inactive editor values in the profile, never in the running configuration.
	if err := c.applyRoutes(raw, diagnostic); err != nil {
		return err
	}
	if raw.Network.Mode == "web" && diagnostic != "routes" && diagnostic != "check" {
		raw.Network.DNS.Mode = "disabled"
		raw.Network.Hosts = nil
	}
	if err := c.applyDNS(raw, diagnostic); err != nil {
		return err
	}
	return c.applyHosts(raw)
}

func (c *profileValidator) applyDNS(raw Profile, diagnostic string) error {
	dnsMode := raw.Network.DNS.Mode
	if dnsMode == "" {
		dnsMode = "disabled"
	}
	switch dnsMode {
	case "auto":
		c.DNS = "auto"
	case "disabled":
		raw.Network.DNS.Domains = nil
	case "manual":
		if len(raw.Network.DNS.Servers) == 0 && c.known("network.dns.servers") {
			return errors.New("手动 DNS 至少需要一个服务器地址")
		}
		for _, s := range raw.Network.DNS.Servers {
			ip, e := netip.ParseAddr(s)
			if e != nil || !ip.Is4() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLoopback() || ((c.Mode == "connect" || c.Mode == "unified_socks") && systemtun.IsReserved(ip)) {
				return fmt.Errorf("DNS 服务器「%s」不可用，请填写有效的单播 IPv4 地址", s)
			}
		}
		c.DNS = strings.Join(raw.Network.DNS.Servers, ",")
	default:
		return errors.New("dns.mode must be auto, manual or disabled")
	}
	if raw.Network.Mode != "tun" && raw.Network.Mode != "unified_socks" && diagnostic != "routes" {
		raw.Network.DNS.Domains = nil
	}
	for _, domain := range raw.Network.DNS.Domains {
		if len(domain) == 0 || len(domain) > 253 {
			return fmt.Errorf("分域后缀「%s」格式错误，例如 corp.example", domain)
		}
		for _, label := range strings.Split(strings.TrimSuffix(domain, "."), ".") {
			if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return fmt.Errorf("分域后缀「%s」格式错误，例如 corp.example", domain)
			}
			for _, r := range label {
				if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
					return fmt.Errorf("分域后缀「%s」格式错误，例如 corp.example", domain)
				}
			}
		}
	}
	c.DNSDomains = strings.Join(raw.Network.DNS.Domains, ",")
	return nil
}

func (c *profileValidator) applyHosts(raw Profile) error {
	c.Hosts = make(map[string][]netip.Addr)
	for name, value := range raw.Network.Hosts {
		host, err := protocol.NormalizeHost(name)
		ip, ipErr := netip.ParseAddr(value)
		if err != nil || c.known("network.hosts."+name) && (ipErr != nil || !protocol.ValidHostIP(ip)) {
			return errors.New("network.hosts requires exact hostnames mapped to unicast IPv4 addresses")
		}
		if _, exists := c.Hosts[host]; exists {
			return errors.New("network.hosts contains duplicate normalized hostnames")
		}
		c.Hosts[host] = []netip.Addr{ip}
	}

	return nil
}

func (c *profileValidator) applyRoutes(raw Profile, diagnostic string) error {
	if raw.Network.Mode == "tun" || raw.Network.Mode == "unified_socks" || diagnostic == "routes" {
		r := raw.Network.Routes
		switch r.Mode {
		case "", "auto":
			c.Routes = "auto"
		case "global":
			c.Routes = "0.0.0.0/0"
		case "manual":
			if len(r.Include) == 0 && c.known("network.routes.include") {
				return errors.New("自定义路由至少需要一个包含网段，例如 10.0.0.0/8")
			}
			for _, v := range r.Include {
				p, e := netip.ParsePrefix(v)
				if e != nil || !p.Addr().Is4() {
					return fmt.Errorf("包含网段「%s」格式错误，请填写 IPv4 网段，例如 10.0.0.0/8", v)
				}
			}
			c.Routes = strings.Join(r.Include, ",")
		default:
			return errors.New("routes.mode must be auto, global or manual")
		}
		for _, v := range r.Exclude {
			if _, err := parseExclusion(v); err != nil {
				return fmt.Errorf("排除地址「%s」格式错误，请填写 IPv4 地址或网段", v)
			}
		}
		c.Exclude = strings.Join(r.Exclude, ",")
	}

	return nil
}
