package auth

import (
	"context"
	"debug/pe"
	"fmt"
	"net"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const clientPlatform = "Windows"

func loginDeviceInfo(_ context.Context, hostname string) (string, string) {
	var buf [256]uint16
	n := uint32(len(buf))
	if windows.GetComputerNameEx(windows.ComputerNameDnsHostname, &buf[0], &n) == nil && n > 0 {
		hostname = windows.UTF16ToString(buf[:n])
	}
	// The Windows agent reads only this product value in the 32-bit view.
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Sangfor\aTrust`, registry.QUERY_VALUE|registry.WOW64_32KEY)
	if err != nil {
		return hostname, ""
	}
	defer key.Close()
	id, _, err := key.GetStringValue("EDRAgentid")
	if err != nil || len(id) > 256 {
		return hostname, ""
	}
	return hostname, strings.TrimSpace(id)
}

func physicalInterface(iface net.Interface) bool {
	const hardwareInterface = 1 // MIB_IF_ROW2.InterfaceAndOperStatusFlags
	row := windows.MibIfRow2{InterfaceIndex: uint32(iface.Index)}
	return windows.GetIfEntry2Ex(windows.MibIfEntryNormalWithoutStatistics, &row) == nil &&
		row.InterfaceAndOperStatusFlags&hardwareInterface != 0
}

func platformFacts() endpointFacts {
	f := endpointFacts{family: "windows", subOS: "windows"}
	version := windows.RtlGetVersion()
	f.version = fmt.Sprintf("%d.%d.%d", version.MajorVersion, version.MinorVersion, version.BuildNumber)
	var process, native uint16
	if windows.IsWow64Process2(windows.CurrentProcess(), &process, &native) == nil {
		switch native {
		case pe.IMAGE_FILE_MACHINE_AMD64:
			f.arch = "x64"
		case pe.IMAGE_FILE_MACHINE_I386:
			f.arch = "x86"
		case pe.IMAGE_FILE_MACHINE_ARM, pe.IMAGE_FILE_MACHINE_ARMNT, pe.IMAGE_FILE_MACHINE_ARM64:
			f.arch = "arm"
		}
	}
	const bios = `HARDWARE\DESCRIPTION\System\BIOS`
	vendor := machineValue(bios, "SystemManufacturer")
	f.brand = machineValue(`SOFTWARE\Microsoft\Windows\CurrentVersion\OEMInformation`, "Manufacturer")
	if f.brand == "" {
		f.brand = vendor
	}
	f.model = machineValue(bios, "SystemProductName")
	if vendor != "" && f.model != "" && !strings.HasPrefix(strings.ToLower(f.model), strings.ToLower(vendor)) {
		f.model = vendor + " " + f.model
	}
	return f
}

func machineValue(path, name string) string {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return ""
	}
	defer key.Close()
	value, _, _ := key.GetStringValue(name)
	return hardwareValue(value)
}
