package easyconnect

import (
	"context"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"math/big"
	"strconv"
)

func passwordKey(auth map[string]string) (*rsa.PublicKey, error) {
	modulus, ok := new(big.Int).SetString(auth["RSA_ENCRYPT_KEY"], 16)
	if !ok || modulus.BitLen() < 1024 || modulus.BitLen() > 8192 {
		return nil, errors.New("invalid VPN RSA key")
	}
	exponent := 65537
	if s := auth["RSA_ENCRYPT_EXP"]; s != "" {
		var err error
		exponent, err = strconv.Atoi(s)
		if err != nil || exponent < 3 || exponent%2 == 0 || exponent > 2147483647 {
			return nil, errors.New("invalid VPN RSA exponent")
		}
	}

	return &rsa.PublicKey{N: modulus, E: exponent}, nil
}

// Probe reads only the public pre-authentication endpoint. Session identifiers
// and cryptographic material are deliberately excluded from the result.
type ProbeResult struct {
	Preferred        string   `json:"preferred,omitempty"`
	PasswordDisabled bool     `json:"password_disabled,omitempty"`
	CertificateAuth  bool     `json:"certificate_auth"`
	OtherMethods     []string `json:"other_methods,omitempty"`
	Version          string   `json:"version"`
	PasswordAuth     bool     `json:"password_auth"`
	CaptchaRequired  bool     `json:"captcha_required"`
}

func (c *Client) Probe(ctx context.Context) (ProbeResult, error) {
	fields, err := c.request(ctx, "GET", "/por/login_auth.csp?apiversion=1", nil)
	if err != nil {
		return ProbeResult{}, err
	}
	return gatewayMethods(fields)
}

func gatewayMethods(f map[string]string) (ProbeResult, error) {
	p := ProbeResult{Version: f["VPNVERSION"], PasswordDisabled: f["Deny_normal_user"] == "1", CaptchaRequired: f["RndImg"] == "1"}
	// StartAuth describes the preferred entry, not the set of allowed methods.
	// Older gateways omit it. A third-party certificate setting alone is not
	// proof that certificate login is offered.
	switch f["StartAuth"] {
	case "0":
		p.Preferred = "cert"
		p.CertificateAuth = true
	case "1":
		p.Preferred = "password"
	case "5":
		p.Preferred = "usb_key"
	}
	_, keyErr := passwordKey(f)
	p.PasswordAuth = keyErr == nil && !p.PasswordDisabled && (f["StartAuth"] == "" || p.Preferred == "password" || f["Deny_normal_user"] == "0")
	for _, item := range []struct{ key, name string }{{"Anonymous", "anonymous"}, {"enablewechatqrcode", "wechat"}, {"DomainSSOEnable", "domain_sso"}} {
		if f[item.key] == "1" {
			p.OtherMethods = append(p.OtherMethods, item.name)
		}
	}
	var plugins []struct {
		Alias string `json:"plugin_alias"`
	}
	if json.Unmarshal([]byte(f["Oauth2_enable"]), &plugins) == nil {
		for _, plugin := range plugins {
			switch plugin.Alias {
			case "dingding", "enterprise_wechat":
				p.OtherMethods = append(p.OtherMethods, plugin.Alias)
			}
		}
	}
	if !validSession(f["TwfID"]) || (!p.PasswordAuth && p.Preferred == "" && !p.PasswordDisabled && len(p.OtherMethods) == 0) {
		return ProbeResult{}, errors.New("endpoint did not return valid EasyConnect authentication fields")
	}
	return p, nil
}
