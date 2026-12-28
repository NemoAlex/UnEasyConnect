//go:build !darwin && !linux && !windows

package systemtun

import (
	"context"
	"errors"
	"net/netip"

	"golang.zx2c4.com/wireguard/tun"
)

func CheckSupport() error                                       { return errors.New("system TUN mode supports macOS, Linux and Windows") }
func createDevice(netip.Addr, Plan) (tun.Device, string, error) { return nil, "", CheckSupport() }
func configureDNS(string, Plan) (func() error, error)           { return nil, CheckSupport() }

func addPrefix(string, netip.Prefix) error                        { return CheckSupport() }
func lookupInterface(context.Context, netip.Addr) (string, error) { return "", CheckSupport() }

func lookupRoute(context.Context, netip.Addr) (routeInfo, error) { return routeInfo{}, CheckSupport() }

func removeHost(name string, r netip.Prefix) error {
	return CheckSupport()
}
