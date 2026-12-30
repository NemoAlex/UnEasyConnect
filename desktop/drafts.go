package main

import (
	"maps"
	"strings"

	"uneasyconnect/internal/atrustspa"
	"uneasyconnect/internal/client"
	"uneasyconnect/internal/config"
)

// Only the active protocol and login method are part of the saved profile.
type transportDraft struct {
	profile client.ProfileFile
	rules   networkDraft
	proxy   proxyForm
}

type gatewayDrafts struct {
	transport *transportDraft
	protocols map[string]client.ProfileFile
	topsec    map[string]client.ProfileFile
	spaCodes  map[string]string
	methods   map[string]loginDraft
	web       bool
}

type loginDraft struct {
	username, password, domain string
	sources                    client.Sources
}

func (c *editorState) takeSources(match func(string) bool) client.Sources {
	refs := client.Sources{}
	for k, s := range c.file.Sources {
		if match(k) {
			refs[k] = s
			delete(c.file.Sources, k)
		}
	}
	return refs
}

func (c *editorState) restoreSources(refs client.Sources) {
	if len(refs) == 0 {
		return
	}
	if c.file.Sources == nil {
		c.file.Sources = client.Sources{}
	}
	maps.Copy(c.file.Sources, refs)
}

// Scope literal security codes to the gateway within this editor draft. An
// incomplete URL while typing must not overwrite a previously entered code.
func (d *gatewayDrafts) switchSPAGateway(v *client.ATrustOptions, oldURL, newURL string) {
	if v == nil {
		return
	}
	old, next := atrustspa.GatewayAuthority(oldURL), atrustspa.GatewayAuthority(newURL)
	if old == next {
		return
	}
	if old != "" {
		if v.SPACode != "" {
			if d.spaCodes == nil {
				d.spaCodes = make(map[string]string)
			}
			d.spaCodes[old] = v.SPACode
		} else {
			delete(d.spaCodes, old)
		}
	} else if v.SPACode != "" {
		// The user entered a new code before finishing the gateway address.
		return
	}
	v.SPACode = d.spaCodes[next]
}

func (c *editorState) switchProtocol(next string) {
	v := &c.file.VPN
	if v.Protocol == next {
		return
	}
	// SSH targets and VPN gateways must never inherit each other's credentials,
	// TLS settings, source commands or routing policy.
	if next == "ssh" || v.Protocol == "ssh" {
		saved := &transportDraft{c.file, c.rulesDraft, c.proxy}
		restored := c.drafts.transport
		c.drafts.transport = saved
		if restored == nil {
			restored = &transportDraft{proxy: readProxy("")}
			f := &restored.profile
			f.VPN.Protocol = next
			f.Network.Mode = c.file.Network.Mode
			if f.Network.Mode == "web" {
				f.Network.Mode = "socks"
			}
			f.Network.DNS.Mode = defaultDNSMode(f.Network.Mode)
			if next == "ssh" {
				f.Network.DNS.Mode = "disabled"
				f.Network.Routes.Mode = "manual"
			}
		}
		c.file.Profile, c.file.Sources = restored.profile.Profile, restored.profile.Sources
		c.rulesDraft, c.proxy = restored.rules, restored.proxy
		c.ensureSocksListen()
		if v.Protocol != next {
			c.switchProtocol(next)
		}
		return
	}
	previousMode := c.file.Network.Mode
	d := &c.drafts
	if d.protocols == nil {
		d.protocols = map[string]client.ProfileFile{}
	}
	var prev client.ProfileFile
	prev.VPN = *v
	prev.Sources = c.takeSources(func(k string) bool { return strings.HasPrefix(k, "vpn.") && k != "vpn.server" })
	d.protocols[v.Protocol] = prev
	if v.Protocol == "atrust" {
		d.web = c.file.Network.Mode == "web"
		if d.web {
			c.file.Network.Mode = "socks"
		}
	}
	dst, ok := d.protocols[next]
	if !ok {
		dst.VPN.Protocol = next
		// Preserve shared credentials on first use, except SMS and non-password methods.
		if v.Topsec.PasswordLogin() && (v.ATrust == nil || v.ATrust.LoginMethod == "" || v.ATrust.LoginMethod == "password") {
			dst.VPN.Username, dst.VPN.Password = v.Username, v.Password
			dst.VPN.TOTPCode, dst.VPN.TOTPSecret = v.TOTPCode, v.TOTPSecret
			dst.Sources = client.Sources{}
			for _, k := range []string{"vpn.username", "vpn.password", "vpn.totp_code", "vpn.totp_secret"} {
				if s, ok := prev.Sources[k]; ok {
					dst.Sources[k] = s
				}
			}
		}
	}
	if next == "atrust" {
		d.switchSPAGateway(dst.VPN.ATrust, dst.VPN.Server, v.Server)
	}
	dst.VPN.Server = v.Server
	*v = dst.VPN
	delete(d.protocols, next)
	c.restoreSources(dst.Sources)
	if next == "atrust" && d.web && c.file.Network.Mode == "socks" {
		c.file.Network.Mode = "web"
	}
	c.ensureAccessMode()
	if previousMode != c.file.Network.Mode {
		c.ensureSocksListen()
	}
	c.requireVerification()
}

func (c *editorState) canSelectUnified() bool {
	return c.external("vpn.protocol") || config.SupportsUnified(c.file.VPN.Protocol, c.file.LoginMethod())
}

func (c *editorState) ensureAccessMode() {
	if c.file.Network.Mode == "unified_socks" && !c.external("network.mode") && !c.canSelectUnified() {
		c.file.Network.Mode = "socks"
		c.ensureSocksListen()
	}
}

func (c *editorState) switchMethod(method, next string) {
	v := &c.file.VPN
	if c.drafts.methods == nil {
		c.drafts.methods = map[string]loginDraft{}
	}
	refs := c.takeSources(func(k string) bool {
		return k == "vpn.username" || k == "vpn.password" || k == "vpn.atrust.auth_domain"
	})
	c.drafts.methods[method] = loginDraft{v.Username, v.Password, v.ATrust.AuthDomain, refs}
	d := c.drafts.methods[next]
	delete(c.drafts.methods, next)
	v.Username, v.Password, v.ATrust.AuthDomain = d.username, d.password, d.domain
	c.restoreSources(d.sources)
	v.ATrust.LoginMethod = next
	c.ensureAccessMode()
	c.requireVerification()
}

func (c *editorState) handoff() bool {
	a := c.file.VPN.ATrust
	return a != nil && (a.LoginMethod == "one_key" || a.LoginMethod == "portal")
}

func (c *editorState) verificationRequired() bool {
	a := c.file.VPN.ATrust
	return c.file.VPN.Topsec.RequiresVerification() || c.easyConnectCert() || a != nil && (a.LoginMethod == "cert" || c.handoff())
}

func (c *editorState) requireVerification() bool {
	tls := &c.file.Connection.TLS
	if c.verificationRequired() && !c.external("connection.tls.verify") && tls.Verify != nil && !*tls.Verify {
		tls.Verify = nil
		if c.suspendedFingerprint != "" {
			tls.Fingerprint, c.suspendedFingerprint = c.suspendedFingerprint, ""
		}
		return true
	}
	return false
}

func (c *editorState) easyConnectCert() bool {
	v := c.file.VPN
	return v.Protocol == "easyconnect" && v.EasyConnect != nil && v.EasyConnect.LoginMethod == "cert"
}

func (c *editorState) switchEasyConnectMethod(next string) {
	v := &c.file.VPN
	if (next == "cert") == c.easyConnectCert() {
		return
	}
	if next == "cert" {
		if c.drafts.methods == nil {
			c.drafts.methods = map[string]loginDraft{}
		}
		refs := c.takeSources(func(k string) bool { return k == "vpn.username" || k == "vpn.password" })
		c.drafts.methods["easyconnect/password"] = loginDraft{username: v.Username, password: v.Password, sources: refs}
		v.Username, v.Password = "", ""

	} else {
		d := c.drafts.methods["easyconnect/password"]
		v.Username, v.Password = d.username, d.password
		c.restoreSources(d.sources)
		delete(c.drafts.methods, "easyconnect/password")
	}
	v.EasyConnect.LoginMethod = next
	c.ensureAccessMode()
	c.requireVerification()
}

// Keep only active credentials in the saved file. The two certificate
// methods share the same certificate selection but never share passwords.
func (c *editorState) switchTopsecMethod(method, next string) {
	v := &c.file.VPN
	if method == next {
		return
	}
	if c.drafts.topsec == nil {
		c.drafts.topsec = map[string]client.ProfileFile{}
	}
	drafts := c.drafts.topsec
	var prev client.ProfileFile
	prev.VPN.Username, prev.VPN.Password = v.Username, v.Password
	prev.VPN.TOTPCode, prev.VPN.TOTPSecret = v.TOTPCode, v.TOTPSecret
	prev.Sources = c.takeSources(func(k string) bool {
		return k == "vpn.username" || k == "vpn.password" || k == "vpn.totp_code" || k == "vpn.totp_secret"
	})
	drafts[method] = prev
	dst := drafts[next]
	delete(drafts, next)
	v.Username, v.Password = dst.VPN.Username, dst.VPN.Password
	v.TOTPCode, v.TOTPSecret = dst.VPN.TOTPCode, dst.VPN.TOTPSecret
	c.restoreSources(dst.Sources)
	wasCert := v.Topsec.UsesCertificate()
	v.Topsec.LoginMethod = next
	if wasCert && !v.Topsec.UsesCertificate() {
		var files client.ProfileFile
		files.VPN.Topsec = &client.TopsecOptions{Certificate: v.Topsec.Certificate}
		files.Sources = c.takeSources(func(k string) bool { return strings.HasPrefix(k, "vpn.topsec.client_certificate.") })
		drafts["files"] = files
		v.Topsec.Certificate = client.TopsecOptions{}.Certificate
	} else if !wasCert && v.Topsec.UsesCertificate() {
		if files, ok := drafts["files"]; ok {
			v.Topsec.Certificate = files.VPN.Topsec.Certificate
			c.restoreSources(files.Sources)
			delete(drafts, "files")
		}
	}
	c.requireVerification()
}
