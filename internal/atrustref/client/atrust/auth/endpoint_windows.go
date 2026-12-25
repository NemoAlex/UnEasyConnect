package auth

import (
	"debug/pe"
	"fmt"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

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
