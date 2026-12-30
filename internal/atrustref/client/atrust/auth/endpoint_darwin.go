package auth

import (
	"context"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const clientPlatform = "Mac"

func loginDeviceInfo(ctx context.Context, hostname string) (string, string) {
	// ComputerName is the user-visible name, which can differ from kern.hostname.
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/sbin/scutil", "--get", "ComputerName").Output()
	if name := strings.TrimRight(string(out), "\r\n"); err == nil && name != "" {
		return name, ""
	}
	return hostname, ""
}

func physicalInterface(iface net.Interface) bool {
	suffix, ok := strings.CutPrefix(iface.Name, "en")
	_, err := strconv.ParseUint(suffix, 10, 32)
	return ok && err == nil
}

func platformFacts() endpointFacts {
	f := endpointFacts{family: "macOS", subOS: "macOS", brand: "Apple"}
	f.model, _ = unix.Sysctl("hw.model")
	f.version, _ = unix.Sysctl("kern.osproductversion")
	f.arch, _ = unix.Sysctl("hw.machine")
	// An Intel process running under Rosetta can see x86_64.
	if arm, _ := unix.SysctlUint32("hw.optional.arm64"); arm == 1 {
		f.arch = "arm64"
	} else if f.arch == "x86_64" {
		f.arch = "x64"
	}
	return f
}
