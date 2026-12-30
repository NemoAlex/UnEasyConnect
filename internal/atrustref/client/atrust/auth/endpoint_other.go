//go:build !linux && !darwin && !windows

package auth

import (
	"context"
	"net"
	"runtime"
)

const clientPlatform = runtime.GOOS

func loginDeviceInfo(_ context.Context, hostname string) (string, string) {
	return hostname, ""
}

func physicalInterface(net.Interface) bool { return false }

func platformFacts() endpointFacts {
	return endpointFacts{family: runtime.GOOS, subOS: runtime.GOOS}
}
