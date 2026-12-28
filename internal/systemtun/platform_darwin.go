//go:build darwin

package systemtun

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"uneasyconnect/internal/protocol"
)

func CheckSupport() error {
	if os.Geteuid() != 0 {
		return errors.New("macOS TUN requires administrator privileges; run this command with sudo")
	}
	return nil
}
func command(name string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %w: %s", name, err, strings.TrimSpace(string(out)))
	}
	return nil
}
func createDevice(ip netip.Addr, _ Plan) (device tun.Device, name string, err error) {
	if err = CheckSupport(); err != nil {
		return nil, "", err
	}
	if !ip.Is4() {
		return nil, "", errors.New("VPN assigned a non-IPv4 address")
	}
	device, err = tun.CreateTUN("utun", 1400)
	if err != nil {
		return nil, "", err
	}
	success := false
	defer func(opened tun.Device) {
		if !success {
			opened.Close()
		}
	}(device)
	name, err = device.Name()
	if err != nil {
		return nil, "", err
	}
	if err = command("/sbin/ifconfig", name, "inet", ip.String(), ip.String(), "netmask", "255.255.255.255", "up"); err != nil {
		return nil, "", err
	}
	// macOS owns routes installed through the utun interface. Closing the utun FD removes
	// the interface and its routes even after SIGKILL, without restore scripts.
	success = true
	return device, name, nil
}

func dnsScript(key string, plan Plan, ports ...uint16) string {
	var b strings.Builder
	b.WriteString("d.init\n")
	b.WriteString("d.add ServerAddresses *")
	for _, ip := range plan.DNS {
		fmt.Fprintf(&b, " %s", ip)
	}
	b.WriteString("\n")
	b.WriteString("d.add SupplementalMatchDomains *")
	if len(plan.Domains) == 0 {
		b.WriteString(" \"\"")
	} else {
		for _, d := range plan.Domains {
			fmt.Fprintf(&b, " %s", d)
		}
	}
	b.WriteString("\n")
	if len(ports) > 0 {
		fmt.Fprintf(&b, "d.add ServerPort # %d\n", ports[0])
		b.WriteString("d.add SearchOrder # 100000\n")
	} else {
		b.WriteString("d.add SearchOrder # 101000\n")
	}
	fmt.Fprintf(&b, "add %s temporary\n", key)
	return b.String()
}
func configureDNS(name string, plan Plan) (func() error, error) {
	if len(plan.DNS) == 0 {
		return func() error { return nil }, nil
	}
	return configureDNSKey("State:/Network/Service/UnEasyConnect-"+name+"/DNS", plan)
}

func configureDNSKey(key string, plan Plan, ports ...uint16) (func() error, error) {
	cmd := exec.Command("/usr/sbin/scutil")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if err = cmd.Start(); err != nil {
		stdin.Close()
		return nil, err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	var once sync.Once
	var closeErr error
	closeDNS := func() error {
		once.Do(func() {
			stdin.Close()
			select {
			case closeErr = <-done:
			case <-time.After(3 * time.Second):
				cmd.Process.Kill()
				closeErr = <-done
			}
		})
		return closeErr
	}
	if _, err = io.WriteString(stdin, dnsScript(key, plan, ports...)); err != nil {
		closeDNS()
		return nil, err
	}
	if err = command("/usr/sbin/scutil", "-w", key, "-t", "3"); err != nil {
		closeDNS()
		return nil, fmt.Errorf("install temporary VPN DNS: %w", err)
	}
	// Keeping stdin open keeps the dynamic-store session alive. EOF on normal
	// exit or parent death removes this temporary DNS key automatically.
	return closeDNS, nil
}

// ConfigureMappingDNS installs a separate supplemental resolver, leaving the
// ordinary VPN DNS resolver intact. Its temporary key dies with scutil stdin.
func ConfigureMappingDNS(name string, address netip.AddrPort, domains []string, _ Plan) (func() error, error) {
	if !address.Addr().IsLoopback() || address.Port() == 0 || len(domains) == 0 {
		return nil, errors.New("invalid local mapping DNS configuration")
	}
	if slices.Contains(domains, ".") {
		return configureDNSKey("State:/Network/Service/UnEasyConnect-"+name+"-Hosts/DNS", Plan{DNS: []netip.Addr{address.Addr()}}, address.Port())
	}
	domains = slices.Clone(domains)
	for i, domain := range domains {
		domain = strings.TrimPrefix(domain, ".")
		domains[i] = domain
		if _, err := protocol.NormalizeHost(domain); err != nil {
			return nil, err
		}
		if strings.ContainsAny(domain, " \t\r\n") {
			return nil, errors.New("invalid mapping domain")
		}
	}
	slices.Sort(domains)
	return configureDNSKey("State:/Network/Service/UnEasyConnect-"+name+"-Hosts/DNS", Plan{DNS: []netip.Addr{address.Addr()}, Domains: slices.Compact(domains)}, address.Port())
}
