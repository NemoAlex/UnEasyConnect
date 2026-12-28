package protocol

import (
	"errors"
	"net/netip"
	"strings"
)

// NormalizeHost accepts exact ASCII hostnames, including single-label names.
func NormalizeHost(name string) (string, error) {
	name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	if len(name) == 0 || len(name) > 253 {
		return "", errors.New("invalid hostname")
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return "", errors.New("hostname must not be an IP address")
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("invalid hostname label")
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return "", errors.New("invalid hostname character")
			}
		}
	}
	return name, nil
}

func ValidHostIP(ip netip.Addr) bool {
	return ip.Is4() && ip.IsGlobalUnicast() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast()
}
