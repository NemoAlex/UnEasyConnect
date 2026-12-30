package auth

import (
	"context"
	"net"
	"os"
	"regexp"
	"strings"

	"golang.org/x/sys/unix"
)

const clientPlatform = "Linux"

func loginDeviceInfo(_ context.Context, hostname string) (string, string) {
	return hostname, ""
}

func physicalInterface(iface net.Interface) bool {
	_, err := os.Stat("/sys/class/net/" + iface.Name + "/device")
	return err == nil
}

var kernelVersion = regexp.MustCompile(`^[0-9]+(\.[0-9]+){0,2}`)

func platformFacts() endpointFacts {
	f := endpointFacts{family: "Linux", brand: dmiValue("chassis_vendor"), model: dmiValue("product_name")}
	var u unix.Utsname
	if unix.Uname(&u) == nil {
		f.family = unix.ByteSliceToString(u.Sysname[:])
		f.version = kernelVersion.FindString(unix.ByteSliceToString(u.Release[:]))
		f.arch = unix.ByteSliceToString(u.Machine[:])
	}
	release, err := os.ReadFile("/etc/os-release")
	if err != nil {
		release, _ = os.ReadFile("/usr/lib/os-release")
	}
	f.subOS = distribution(string(release))
	if f.subOS == "" {
		f.subOS = f.family
	}
	return f
}

func distribution(release string) string {
	var id, name string
	for line := range strings.SplitSeq(release, "\n") {
		key, value, _ := strings.Cut(line, "=")
		value = strings.Trim(strings.TrimSpace(value), "\"'")
		switch key {
		case "NAME":
			name = value
		case "ID":
			id = value
		}
	}
	switch strings.ToLower(id) {
	case "ubuntu":
		return "Ubuntu"
	case "kylin":
		return "Kylin"
	case "uos":
		return "UOS"
	}
	if name != "" {
		return name
	}
	return id
}

func dmiValue(key string) string {
	for _, dir := range []string{"/sys/class/dmi/id/", "/sys/devices/virtual/dmi/id/"} {
		if value, err := os.ReadFile(dir + key); err == nil {
			return hardwareValue(string(value))
		}
	}
	return ""
}
