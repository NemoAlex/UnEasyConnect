package auth

import (
	"net"
	"os"
	"slices"
	"strings"
)

type endpointFacts struct {
	family, version, arch, subOS string
	brand, model, hostname       string
	ip, mac                      string
}

func (f endpointFacts) apply(env map[string]any) {
	for key, value := range map[string]string{
		"endpoint.os.family":     f.family,
		"endpoint.os.version":    f.version,
		"endpoint.os.arch":       f.arch,
		"endpoint.os.sub_os":     f.subOS,
		"endpoint.device_brand":  f.brand,
		"endpoint.device_model":  f.model,
		"endpoint.device.type":   f.model,
		"endpoint.os.hostname":   f.hostname,
		"endpoint.client_ips":    f.ip,
		"endpoint.mac_addresses": f.mac,
	} {
		// Remove strategy placeholders for facts we could not determine.
		if value == "" {
			delete(env, key)
		} else if key == "endpoint.client_ips" || key == "endpoint.mac_addresses" {
			env[key] = []string{value}
		} else {
			env[key] = value
		}
	}
}

func collectEndpointFacts(local *net.TCPAddr) endpointFacts {
	f := platformFacts()
	f.hostname, _ = os.Hostname()
	if local == nil || !local.IP.IsGlobalUnicast() {
		return f
	}
	f.ip = local.IP.String()
	interfaces, _ := net.Interfaces()
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			if n, ok := addr.(*net.IPNet); ok && n.IP.Equal(local.IP) {
				f.mac = interfaceMAC(iface.HardwareAddr)
				return f
			}
		}
	}
	return f
}

func interfaceMAC(mac net.HardwareAddr) string {
	if len(mac) != 6 || mac[0]&1 != 0 {
		return ""
	}
	for _, b := range mac {
		if b != 0 {
			return mac.String()
		}
	}
	return ""
}

// The login payload lists hardware adapters. reportEnv instead uses the
// single interface carrying the gateway connection.
func loginMACs(interfaces []net.Interface, physical func(net.Interface) bool) []string {
	macs := []string{}
	var fallback string
	for _, iface := range interfaces {
		if iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		mac := interfaceMAC(iface.HardwareAddr)
		if mac == "" {
			continue
		}
		if physical(iface) {
			macs = append(macs, mac)
		} else if fallback == "" || mac < fallback {
			fallback = mac
		}
	}
	if len(macs) == 0 && fallback != "" {
		return []string{fallback}
	}
	slices.Sort(macs)
	return slices.Compact(macs)
}

func hardwareValue(value string) string {
	value = strings.TrimSpace(value)
	switch strings.ToLower(value) {
	case "unknown", "none", "n/a", "not specified", "default string", "system manufacturer", "system product name", "to be filled by o.e.m.", "to be filled by oem":
		return ""
	}
	return value
}
