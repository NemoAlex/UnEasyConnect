package systemtun

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

func addPrefix(name string, r netip.Prefix) error {
	err := command("netsh", "interface", "ipv4", "add", "route", "prefix="+r.String(), "interface="+name, "store=active")
	if err != nil {
		setup := windowsSetupError("route", "添加路由", err).(*SetupError)
		switch setup.Reason {
		case "already_exists":
			return os.ErrExist
		case "access_denied":
			return os.ErrPermission
		}
	}
	return err
}

func lookupRoute(ctx context.Context, ip netip.Addr) (routeInfo, error) {
	name, err := lookupInterface(ctx, ip)
	if err != nil {
		return routeInfo{}, err
	}
	dev, err := net.InterfaceByName(name)
	if err != nil {
		return routeInfo{}, err
	}
	info := routeInfo{iface: name}
	var table *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(windows.AF_INET, &table); err != nil {
		return info, err
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	// GetBestInterfaceEx identifies the winning adapter. Match its most
	// specific active IPv4 prefix rather than treating it as a /32.
	for _, row := range table.Rows() {
		dst := row.DestinationPrefix
		if row.InterfaceIndex != uint32(dev.Index) || dst.Prefix.Family != windows.AF_INET || row.ValidLifetime == 0 || row.Loopback != 0 {
			continue
		}
		var raw [4]byte
		binary.NativeEndian.PutUint32(raw[:], dst.Prefix.Data[0])
		p := netip.PrefixFrom(netip.AddrFrom4(raw), int(dst.PrefixLength))
		if p.Contains(ip) && p.Bits() > info.prefix.Bits() {
			info.prefix = p.Masked()
		}
	}
	const required = net.FlagUp | net.FlagPointToPoint
	info.tunnel = dev.Flags&required == required && dev.Flags&(net.FlagLoopback|net.FlagBroadcast) == 0
	return info, nil
}

func removeHost(name string, r netip.Prefix) error {
	return command("netsh", "interface", "ipv4", "delete", "route", "prefix="+r.String(), "interface="+name, "store=active")
}
