package auth

import "golang.org/x/sys/unix"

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
