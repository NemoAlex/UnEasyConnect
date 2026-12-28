package systemtun

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
)

func TestDarwinAddArgs(t *testing.T) {
	for _, tc := range []struct{ prefix, kind, destination string }{
		{"192.0.2.11/32", "-host", "192.0.2.11"},
		{"192.0.2.11/24", "-net", "192.0.2.0/24"},
		{"0.0.0.0/0", "-net", "0.0.0.0/0"},
	} {
		got := darwinAddArgs("utun7", netip.MustParsePrefix(tc.prefix))
		if !slices.Equal(got, []string{"-n", "add", tc.kind, tc.destination, "-interface", "utun7"}) {
			t.Fatal("unexpected route arguments")
		}
	}
}

func TestDarwinAddResult(t *testing.T) {
	const host = "add host 192.0.2.11: gateway utun7"
	const network = "add net 192.0.2.0/24: gateway utun7"
	const exists = "route: writing to routing socket: File exists"
	exit := errors.New("exit status 1")
	for _, tc := range []struct {
		name, stdout, stderr string
		cmdErr, want         error
	}{
		{"quiet", "", "", nil, nil},
		{"host", host, "", nil, nil},
		{"network", network, "", nil, nil},
		{"no_gateway", "add net 192.0.2.0/24", "", nil, nil},
		{"gateway_address", host + " (192.0.2.1)", "", nil, nil},
		{"network_flags", network + " flags 0x803", "", nil, nil},
		{"duplicate", host + ": File exists", exists, exit, os.ErrExist},
		{"duplicate_zero_status", network + ": File exists", "", nil, os.ErrExist},
		{"duplicate_stderr_only", "", exists, nil, os.ErrExist},
		{"duplicate_with_other_error", network + ": not in table", exists, exit, errDarwinRoute},
		{"not_in_table", network + ": not in table", "", nil, errDarwinRoute},
		{"write_error", host, "route: writing to routing socket: No buffer space available", nil, errDarwinRoute},
		{"unreachable", network + ": Network is unreachable", "", nil, errDarwinRoute},
		{"unknown_error", host, "route: unexpected", nil, errDarwinRoute},
		{"extra_stdout", host + "\nmessage indicates error 12", "", nil, errDarwinRoute},
		{"unrelated_file", "", "unrelated file: File exists", exit, errDarwinRoute},
		{"failed_exit", host, "", exit, errDarwinRoute},
		{"permission", host, "route: writing to routing socket: Operation not permitted", nil, os.ErrPermission},
		{"not_root", "", "route: must be root to alter routing table", exit, os.ErrPermission},
		{"exec_permission", "", "", os.ErrPermission, os.ErrPermission},
		{"timeout", network, exists, context.DeadlineExceeded, context.DeadlineExceeded},
		{"canceled", "", exists, context.Canceled, context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := darwinAddResult(tc.stdout, tc.stderr, tc.cmdErr)
			if !errors.Is(got, tc.want) {
				t.Fatal("unexpected route result")
			}
			if got != nil && (strings.Contains(got.Error(), "192.0.2.") || strings.Contains(got.Error(), "utun7")) {
				t.Fatal("route error included unredacted network details")
			}
		})
	}
}

func TestDarwinTunnelIdentity(t *testing.T) {
	if !utunName.MatchString("utun17") || !activePointToPoint(net.FlagPointToPoint|net.FlagUp|net.FlagMulticast) {
		t.Fatal("an active point-to-point utun was not recognized")
	}
	for _, name := range []string{"utun", "utun7X", "fakeutun12", "en0", "lo0", "utun7\n"} {
		if utunName.MatchString(name) {
			t.Fatal("non-utun interface accepted")
		}
	}
	for _, flags := range []net.Flags{0, net.FlagUp, net.FlagPointToPoint, net.FlagLoopback | net.FlagPointToPoint | net.FlagUp} {
		if activePointToPoint(flags) {
			t.Fatal("unverified tunnel accepted")
		}
	}
}

func TestRouteInterfaceDarwin(t *testing.T) {
	const host = `   route to: 192.0.2.11
destination: 192.0.2.11
  interface: utun17
      flags: <UP,HOST,DONE,STATIC,IFREF>
 recvpipe  sendpipe  ssthresh  rtt,msec    rttvar  hopcount      mtu     expire
       0         0         0         0         0         0      1400         0`
	const network = `   route to: 192.0.2.11
destination: 192.0.2.0
       mask: 255.255.255.0
    gateway: 192.0.2.1
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING>`
	ip := netip.MustParseAddr("192.0.2.11")
	for _, tc := range []struct{ name, text, iface, prefix string }{
		{"host", host, "utun17", "192.0.2.11/32"},
		{"metrics", strings.Replace(host, "1400         0", "1400L      -12", 1), "utun17", "192.0.2.11/32"},
		{"network", network, "en0", "192.0.2.0/24"},
		{"no_inferred_host", strings.Replace(host, "HOST,", "", 1), "utun17", ""},
		{"noncontiguous", strings.Replace(network, "255.255.255.0", "255.0.255.0", 1), "en0", ""},
		{"unknown_mask", strings.Replace(network, "255.255.255.0", "unknown", 1), "en0", ""},
		{"default", strings.Replace(network, "192.0.2.0\n       mask: 255.255.255.0", "default", 1), "en0", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			info, err := parseDarwinRoute(tc.text, ip)
			if err != nil || info.iface != tc.iface || info.tunnel {
				t.Fatal("incorrect egress interface or inferred a tunnel from a name alone")
			}
			if tc.prefix == "" && info.prefix.IsValid() || tc.prefix != "" && info.prefix.String() != tc.prefix {
				t.Fatal("unexpected route prefix")
			}
		})
	}
	for _, text := range []string{
		"", "interface: utun17", host + "\ninterface: en0", host + "\nflags: <UP>",
		host + "\nroute: not in table",
		host + "\nnot in table",
		host + "\nmessage indicates error 12",
		strings.Replace(host, "destination: 192.0.2.11", "destination: 192.0.2.12", 1),
		strings.Replace(network, "destination: 192.0.2.0", "destination: 192.0.2.1", 1),
		strings.Replace(host, "utun17", "", 1),
		strings.Replace(host, "utun17", "utun17 en0", 1),
		strings.Replace(host, "192.0.2.11", "192.0.2.12", 1),
		strings.Replace(host, "UP,", "", 1),
		strings.Replace(host, "HOST", "REJECT", 1),
		strings.Replace(host, "HOST", "BLACKHOLE", 1),
		strings.Replace(host, "HOST", " BLACKHOLE", 1),
		strings.Replace(host, "HOST", "DEAD", 1),
	} {
		if _, err := parseDarwinRoute(text, ip); err == nil {
			t.Fatal("accepted ambiguous or unusable route")
		}
	}
}

func TestDarwinDeleteReceipt(t *testing.T) {
	ip := netip.MustParseAddr("10.0.1.2")
	if err := darwinDeleteResult("utun4", ip, "denied", "Permission ", nil); !errors.Is(err, errDarwinRoute) {
		t.Fatal("combined unrelated stdout and stderr", err)
	}
	for text, ok := range map[string]bool{"": true, "delete host 10.0.1.2: gateway utun4": true, "delete host 10.0.1.2: gateway utun5": false, "delete host 10.0.1.3": false, "route: not in table": false} {
		if (darwinDeleteResult("utun4", ip, text, "", nil) == nil) != ok {
			t.Error(text)
		}
	}
}
