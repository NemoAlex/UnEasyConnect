package systemtun

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

var (
	errDarwinRoute = errors.New("macOS route command failed")
	utunName       = regexp.MustCompile(`^utun[0-9]+$`)
	addReceipt     = regexp.MustCompile(`^add\s+(host|net|network)\s+(default|[0-9./]+)(:\s+gateway\s+[a-zA-Z0-9_.-]+(\s+\([0-9.]+\))?)?(\s+flags\s+(0x)?[0-9a-fA-F]+)?$`)
	deleteReceipt  = regexp.MustCompile(`^delete\s+host\s+([0-9.]+)(:\s+gateway\s+([a-zA-Z0-9_.-]+))?$`)
	routeMetrics   = regexp.MustCompile(`^(-?[0-9]+L?\s*)+$`)
)

// Keep stdout separate from diagnostics, and never expose either: they contain
// the gateway, interface names and private network addresses.
func darwinRoute(ctx context.Context, args ...string) (string, string, error) {
	cmd := exec.CommandContext(ctx, "/sbin/route", args...)
	cmd.Env = append(cmd.Environ(), "LC_ALL=C")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	return strings.TrimSpace(string(out)), strings.TrimSpace(stderr.String()), err
}

func darwinAddArgs(name string, r netip.Prefix) []string {
	if r.Bits() == 32 {
		return []string{"-n", "add", "-host", r.Addr().String(), "-interface", name}
	}
	return []string{"-n", "add", "-net", r.Masked().String(), "-interface", name}
}

func addPrefix(name string, r netip.Prefix) error {
	if !r.IsValid() || !r.Addr().Is4() || !utunName.MatchString(name) {
		return errDarwinRoute
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return darwinAddResult(darwinRoute(ctx, darwinAddArgs(name, r)...))
}

func darwinRouteError(err error, text string) error {
	switch {
	case errors.Is(err, context.Canceled):
		return context.Canceled
	case errors.Is(err, context.DeadlineExceeded), strings.Contains(text, "Operation timed out"):
		return context.DeadlineExceeded
	case errors.Is(err, os.ErrPermission), strings.Contains(text, "Operation not permitted"),
		strings.Contains(text, "Permission denied"), strings.Contains(text, "must be root to alter routing table"):
		return os.ErrPermission
	}
	return errDarwinRoute
}

// Even a successful exit must not hide a routing socket error. Only a
// recognized EEXIST response can trigger inspection of an existing route.
func darwinAddResult(out, stderr string, err error) error {
	if err == nil && stderr == "" && (out == "" || addReceipt.MatchString(out)) {
		return nil
	}
	failure := darwinRouteError(err, stderr+"\n"+out)
	if failure != errDarwinRoute {
		return failure
	}
	exists := false
	for line := range strings.SplitSeq(stderr+"\n"+out, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "", addReceipt.MatchString(line):
		case line == "route: writing to routing socket: File exists", line == "route: write to routing socket: File exists",
			strings.HasSuffix(line, ": File exists") && addReceipt.MatchString(strings.TrimSuffix(line, ": File exists")):
			exists = true
		default:
			return errDarwinRoute
		}
	}
	if exists {
		return os.ErrExist
	}
	return errDarwinRoute
}

func lookupInterface(ctx context.Context, ip netip.Addr) (string, error) {
	info, err := darwinEffectiveRoute(ctx, ip)
	return info.iface, err
}

func lookupRoute(ctx context.Context, ip netip.Addr) (routeInfo, error) {
	info, err := darwinEffectiveRoute(ctx, ip)
	if err == nil && utunName.MatchString(info.iface) {
		if dev, e := net.InterfaceByName(info.iface); e == nil {
			info.tunnel = activePointToPoint(dev.Flags)
		}
	}
	return info, err
}

func activePointToPoint(flags net.Flags) bool {
	const required = net.FlagUp | net.FlagPointToPoint
	return flags&required == required && flags&net.FlagLoopback == 0
}

func darwinEffectiveRoute(ctx context.Context, ip netip.Addr) (routeInfo, error) {
	if !ip.Is4() {
		return routeInfo{}, errDarwinRoute
	}
	// Never request an interface scope: it would hide the kernel's normal choice.
	out, stderr, err := darwinRoute(ctx, "-n", "get", "-inet", "-host", ip.String())
	if err != nil || stderr != "" {
		return routeInfo{}, darwinRouteError(err, stderr+"\n"+out)
	}
	return parseDarwinRoute(out, ip)
}

func parseDarwinRoute(out string, ip netip.Addr) (routeInfo, error) {
	fields := make(map[string]string)
	for line := range strings.SplitSeq(out, "\n") {
		line = strings.TrimSpace(line)
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			if line == "" || strings.HasPrefix(line, "recvpipe ") || routeMetrics.MatchString(line) {
				continue
			}
			return routeInfo{}, errDarwinRoute
		}
		switch k {
		case "route to", "destination", "mask", "gateway", "interface", "flags":
			v = strings.TrimSpace(v)
			if fields[k] != "" || v == "" || k != "flags" && len(strings.Fields(v)) != 1 {
				return routeInfo{}, errDarwinRoute
			}
			fields[k] = v
		default:
			return routeInfo{}, errDarwinRoute
		}
	}
	flags := fields["flags"]
	if fields["route to"] != ip.String() || fields["interface"] == "" ||
		!strings.HasPrefix(flags, "<") || !strings.HasSuffix(flags, ">") {
		return routeInfo{}, errDarwinRoute
	}
	var up, host bool
	for flag := range strings.SplitSeq(flags[1:len(flags)-1], ",") {
		switch strings.ToUpper(strings.TrimSpace(flag)) {
		case "UP":
			up = true
		case "HOST":
			host = true
		case "", "REJECT", "BLACKHOLE", "DEAD", "CONDEMNED", "DOWN", "BROADCAST", "MULTICAST":
			return routeInfo{}, errDarwinRoute
		}
	}
	if !up {
		return routeInfo{}, errDarwinRoute
	}

	// A usable interface does not prove the prefix. Never infer /32 from a
	// lookup destination alone or round a non-contiguous mask into a prefix.
	info := routeInfo{iface: fields["interface"]}
	dest, err := netip.ParseAddr(fields["destination"])
	if err != nil || !dest.Is4() {
		return info, nil
	}
	bits := 32
	if fields["mask"] != "" {
		mask, err := netip.ParseAddr(fields["mask"])
		if err != nil || !mask.Is4() {
			return info, nil
		}
		ones, size := net.IPMask(mask.AsSlice()).Size()
		if size != 32 || host && ones != 32 {
			return info, nil
		}
		bits = ones
	} else if !host {
		return info, nil
	}
	p := netip.PrefixFrom(dest, bits)
	if p != p.Masked() || !p.Contains(ip) {
		return routeInfo{}, errDarwinRoute
	}
	info.prefix = p
	return info, nil
}

func removeHost(name string, r netip.Prefix) error {
	if !r.IsValid() || !r.Addr().Is4() || !utunName.MatchString(name) {
		return errDarwinRoute
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if !r.IsSingleIP() {
		out, stderr, err := darwinRoute(ctx, "-n", "delete", "-net", r.Masked().String(), "-interface", name)
		if err != nil || stderr != "" || out != "" && !strings.HasPrefix(out, "delete net") {
			return darwinRouteError(err, stderr+"\n"+out)
		}
		return nil
	}
	out, stderr, err := darwinRoute(ctx, "-n", "delete", "-host", r.Addr().String(), "-interface", name)
	return darwinDeleteResult(name, r.Addr(), out, stderr, err)
}

func darwinDeleteResult(name string, ip netip.Addr, out, stderr string, err error) error {
	if err != nil || stderr != "" {
		return darwinRouteError(err, stderr+"\n"+out)
	}
	if out != "" {
		match := deleteReceipt.FindStringSubmatch(out)
		if match == nil || match[1] != ip.String() || match[3] != "" && match[3] != name {
			return errDarwinRoute
		}
	}
	return nil
}
