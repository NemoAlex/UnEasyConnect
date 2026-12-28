package topsec

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"uneasyconnect/internal/protocol"
)

// parseRouteResources recovers route topology, not a packet authorization policy.
// As in ConfigureRouteForACL, source/port/time/action restrictions remain enforced
// by the gateway. A deny rule must not punch a routing hole for overlapping grants.
func parseRouteResources(data []byte) (protocol.Resources, error) {
	cfg, err := parseNetworkConfig(data)
	if err != nil {
		return protocol.Resources{}, err
	}
	var doc struct {
		Net struct {
			Permit *int `json:"acl_permit"`
			Type   *int `json:"tunnel_type"`
		} `json:"net_param"`
		ACL []struct {
			IP        string `json:"d_ip_v4"`
			Extended  string `json:"d_ip_v6"`
			Mask      string `json:"d_mask"`
			Exclusive string `json:"exclusive_addr"`
			Action    *int   `json:"action"`
		} `json:"acl_list"`
	}
	if json.Unmarshal(data, &doc) != nil || doc.ACL == nil || len(doc.ACL) > 500 {
		return protocol.Resources{}, errors.New("invalid or missing TopSAP route ACL (maximum 500 entries)")
	}
	if doc.Net.Permit == nil || *doc.Net.Permit != 1 || doc.Net.Type == nil || *doc.Net.Type != 0 {
		return protocol.Resources{}, errors.New("TopSAP automatic routes require split ACL mode (acl_permit=1, tunnel_type=0)")
	}
	result := protocol.Resources{DNS: cfg.DNS}
	seen := map[netip.Prefix]bool{}
	bypass := map[netip.Prefix]bool{}
	for i, entry := range doc.ACL {
		invalid := func() (protocol.Resources, error) {
			return protocol.Resources{}, fmt.Errorf("unsupported or malformed TopSAP route ACL entry %d", i)
		}
		if len(entry.Exclusive) > 255 || len(entry.Extended) > 63 {
			return invalid()
		}
		if entry.Action == nil || (*entry.Action != 0 && *entry.Action != 1) {
			return invalid()
		}
		address := entry.IP
		// Despite its name this field also holds IPv4 in NG. The official parser
		// overwrites d_ip_v4 with it when it is a nonempty IPv4 string.
		if entry.Extended != "" {
			address = entry.Extended
		}
		prefix, err := ipv4MaskPrefix(address, entry.Mask)
		if err != nil {
			return invalid()
		}
		// Native ConfigureRouteForACL skips this unspecified /32 sentinel.
		if !(prefix.Addr().IsUnspecified() && prefix.Bits() == 32) {
			if !seen[prefix] {
				result.Routes = append(result.Routes, prefix)
				seen[prefix] = true
			}
		}
		if entry.Exclusive != "" {
			for _, item := range strings.Split(entry.Exclusive, ",") {
				parts := strings.Split(strings.TrimSpace(item), "/")
				if len(parts) != 2 {
					return invalid()
				}
				p, e := ipv4MaskPrefix(parts[0], parts[1])
				if e != nil {
					return invalid()
				}
				if !bypass[p] {
					result.Bypass = append(result.Bypass, p)
					bypass[p] = true
				}
			}
		}
	}
	if len(result.Routes) == 0 {
		return protocol.Resources{}, errors.New("TopSAP ACL contains no IPv4 split routes")
	}
	return result, nil
}

func ipv4MaskPrefix(address, mask string) (netip.Prefix, error) {
	ip, err := netip.ParseAddr(address)
	if err != nil || !ip.Is4() {
		return netip.Prefix{}, errors.New("invalid IPv4")
	}
	m := net.ParseIP(mask).To4()
	if m == nil {
		return netip.Prefix{}, errors.New("invalid mask")
	}
	ones, bits := net.IPMask(m).Size()
	if bits != 32 {
		return netip.Prefix{}, errors.New("noncontiguous mask")
	}
	return netip.PrefixFrom(ip, ones).Masked(), nil
}
