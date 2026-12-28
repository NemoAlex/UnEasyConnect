package client

import (
	"errors"
	"net/netip"
	"strconv"
	"strings"

	"uneasyconnect/internal/protocol"
)

// NetworkRuleKey also normalizes /32 and masked CIDRs for duplicate checks.
func NetworkRuleKey(target, port string) (string, error) {
	target = strings.TrimSpace(target)
	if p, err := parseExclusion(target); err == nil {
		target = p.String()
		if p.Bits() == 32 {
			if !protocol.ValidHostIP(p.Addr()) {
				return "", errors.New("请填写有效的 IPv4 地址")
			}
			target = p.Addr().String()
		}
	} else {
		host, wildcard := strings.CutPrefix(target, "*.")
		name, err := protocol.NormalizeHost(host)
		if err != nil || strings.Trim(name, "0123456789.") == "" {
			return "", errors.New("请填写 IPv4 地址、CIDR 网段或域名")
		}
		target = name
		if wildcard {
			target = "*." + name
		}
	}
	if port = strings.TrimSpace(port); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return "", errors.New("端口须为 1 至 65535，留空表示全部")
		}
		target += ":" + strconv.Itoa(int(n))
	}
	return target, nil
}

func SplitNetworkRule(key string) (target, port string) {
	target, port, _ = strings.Cut(key, ":")
	return
}

// Match the most specific target first, then prefer an exact TCP port.
// Domain rules use the original SOCKS request, before any VPN DNS lookup.
func (g GatewaySettings) ownerFor(host string, port uint16) string {
	if len(g.Routes) == 0 {
		return ""
	}
	suffix := ":" + strconv.Itoa(int(port))
	match := func(key string) string {
		if owner := g.Routes[key+suffix]; owner != "" {
			return owner
		}
		return g.Routes[key]
	}
	if owner := match(host); owner != "" {
		return owner
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		for n := 31; n >= 0; n-- {
			if owner := match(netip.PrefixFrom(ip, n).Masked().String()); owner != "" {
				return owner
			}
		}
	} else {
		for {
			_, rest, ok := strings.Cut(host, ".")
			if !ok {
				break
			}
			if owner := match("*." + rest); owner != "" {
				return owner
			}
			host = rest
		}
	}
	return ""
}

// selectRoute is the sole owner selection rule for both ingress paths.
// Offline scopes still participate in ranking. Authorization and availability
// are checked on the chosen member only, never by trying another candidate.
func selectRoute[T any](settings GatewaySettings, host string, port uint16, scopes map[string]T, rank func(T) int) (string, string) {
	if owner := settings.ownerFor(host, port); owner != "" {
		return owner, "offline"
	}
	best, owner, reason := 0, "", "unmatched"
	for id, scope := range scopes {
		score := rank(scope)
		if score == 0 || score < best {
			continue
		}
		if score == best {
			owner, reason = "", "conflict"
			continue
		}
		best, owner, reason = score, id, "offline"
	}
	return owner, reason
}
