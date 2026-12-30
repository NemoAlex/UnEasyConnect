package client

import (
	"errors"
	"strings"
)

// Only the editor has unresolved settings. At runtime c.sources still
// identifies source bindings, but all active settings have been resolved.
type profileValidator struct {
	Config
	unknown Sources
}

func (c *profileValidator) known(keys ...string) bool {
	for _, key := range keys {
		if _, ok := c.unknown[key]; ok {
			return false
		}
	}
	return true
}

func (refs Sources) validateKnown(raw Profile, path string, saving bool) error {
	diagnostic := "probe"
	if saving {
		diagnostic = ""
	}
	_, err := validateProfile(raw, refs, path, diagnostic, refs)
	return err
}

// Use the same field rules for edits and connections. Defer only checks
// that require an unknown value, never an entire section of the profile.
func validateProfile(raw Profile, refs Sources, path, diagnostic string, unknown Sources) (Config, error) {
	c := profileValidator{Config: Config{sources: refs, profilePath: path, totpCode: raw.VPN.TOTPCode}, unknown: unknown}
	hasUser := raw.VPN.Username != "" || refs["vpn.username"].Present()
	hasPassword := raw.VPN.Password != "" || refs["vpn.password"].Present()
	c.Protocol = raw.VPN.Protocol
	c.Server = raw.VPN.Server
	c.Username = raw.VPN.Username
	c.Password = raw.VPN.Password
	if c.known("vpn.protocol") && c.Protocol != "easyconnect" && c.Protocol != "atrust" && c.Protocol != "topsec" && c.Protocol != "ssh" {
		return c.Config, errors.New("vpn.protocol must be easyconnect, atrust, topsec or ssh")
	}
	c.TOTPSecret = strings.TrimSpace(raw.VPN.TOTPSecret)
	if c.TOTPSecret != "" {
		secret, err := parseTOTPSecret(c.TOTPSecret)
		if err != nil {
			return c.Config, err
		}
		c.TOTPSecret = secret
	}
	if err := c.applyTopsec(raw, diagnostic, hasUser, hasPassword); err != nil {
		return c.Config, err
	}
	if err := c.applyATrust(raw, diagnostic, hasUser, hasPassword); err != nil {
		return c.Config, err
	}
	if err := c.applyEasyConnect(raw, diagnostic, hasUser, hasPassword); err != nil {
		return c.Config, err
	}
	if c.Protocol != "ssh" && c.known("vpn.server", "vpn.protocol") {
		if err := c.validateGateway(); err != nil {
			return c.Config, err
		}
	}
	if err := c.applyTiming(raw); err != nil {
		return c.Config, err
	}
	if err := c.applyOutbound(raw, path); err != nil {
		return c.Config, err
	}
	if err := c.applyTLS(raw); err != nil {
		return c.Config, err
	}
	if c.known("network.mode") {
		if err := c.applyMode(raw); err != nil {
			return c.Config, err
		}
		if err := c.applyNetworkRules(raw, diagnostic); err != nil {
			return c.Config, &NetworkRuleError{err}
		}
		if (diagnostic == "" || unknown != nil) && c.known("network.socks_listen") {
			if err := c.validateListener(); err != nil {
				return c.Config, err
			}
		}
	}
	if c.Protocol != "ssh" && diagnostic != "probe" && c.known("vpn.protocol", "vpn."+c.Protocol+".login_method") {
		if err := c.validateCredentials(hasUser, hasPassword); err != nil {
			return c.Config, err
		}
	}
	cert := "vpn." + c.Protocol + ".client_certificate."
	if c.known("vpn.protocol", cert+"cert", cert+"key") {
		if err := c.applyCertificatePaths(path); err != nil {
			return c.Config, err
		}
	}
	return c.Config, nil
}
