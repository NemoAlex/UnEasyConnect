package systemtun

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
)

func addPrefix(name string, r netip.Prefix) error {
	err := command("ip", "route", "add", r.String(), "dev", name)
	if err != nil {
		switch {
		case strings.HasSuffix(err.Error(), ": RTNETLINK answers: File exists"):
			return os.ErrExist
		case strings.HasSuffix(err.Error(), ": RTNETLINK answers: Operation not permitted"):
			return os.ErrPermission
		}
	}
	return err
}

func linuxMatchedPrefix(text string, ip netip.Addr) netip.Prefix {
	f := strings.Fields(text)
	if len(f) == 0 || strings.Contains(strings.TrimSpace(text), "\n") {
		return netip.Prefix{}
	}
	p, err := netip.ParsePrefix(f[0])
	if err != nil {
		if f[0] == ip.String() {
			return netip.PrefixFrom(ip, 32)
		}
		return netip.Prefix{}
	}
	if !p.Contains(ip) || p.Masked() != p {
		return netip.Prefix{}
	}
	return p
}

func lookupRoute(ctx context.Context, ip netip.Addr) (routeInfo, error) {
	// A plain "get" returns a synthesized host entry even for a default route.
	// fibmatch returns the actual matched FIB prefix; require agreement.
	actual, err := lookupInterface(ctx, ip)
	if err != nil || actual == "" {
		return routeInfo{}, err
	}
	out, err := exec.CommandContext(ctx, "ip", "-4", "-o", "route", "get", "fibmatch", ip.String()).Output()
	if err != nil {
		return routeInfo{}, err
	}
	if parseRouteInterface(string(out)) != actual {
		return routeInfo{}, errors.New("route changed during lookup")
	}
	info := routeInfo{iface: actual, prefix: linuxMatchedPrefix(string(out), ip)}
	if dev, err := net.InterfaceByName(actual); err == nil {
		const required = net.FlagUp | net.FlagPointToPoint | net.FlagRunning
		info.tunnel = dev.Flags&required == required && dev.Flags&(net.FlagLoopback|net.FlagBroadcast) == 0
	}
	return info, nil
}

func removeHost(name string, r netip.Prefix) error {
	return command("ip", "route", "del", r.String(), "dev", name)
}
