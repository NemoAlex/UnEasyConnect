// Package topsec implements the experimentally recovered TopSAP protocol.
package topsec

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
)

// AuthConfig contains advertised capabilities, not proof of account eligibility.
type AuthConfig struct {
	Version      string `json:"vpn_version"`
	Password     string `json:"pswd"`
	Certificate  string `json:"cert"`
	TwoFactor    string `json:"twofactor"`
	OAuthSwitch  string `json:"oauth2_switch,omitempty"`
	Provider     string `json:"oauth2_server,omitempty"`
	oauthURL     string
	Captcha      string `json:"gid"`
	ClientCheck  string `json:"check_client_before_login"`
	AuthProtocol string `json:"auth_protocol"`
	DataProtocol string `json:"data_protocol"`
	AuthPort     string `json:"auth_port"`
	DataPort     string `json:"data_port"`
	MTU          int    `json:"mtu"`
}

// ParseAuthConfig accepts JSON plus unquoted ASCII object keys, as emitted by
// auth_param. It never evaluates JavaScript. Identical duplicate fields occur
// on real gateways; conflicting duplicates are rejected rather than guessed.
func ParseAuthConfig(src []byte) (AuthConfig, error) {
	var c AuthConfig
	if len(src) > 1<<20 {
		return c, errors.New("TopSAP auth configuration too large")
	}
	normalized, err := normalizeObjectKeys(src)
	if err != nil {
		return c, err
	}
	d := json.NewDecoder(bytes.NewReader(normalized))
	tok, err := d.Token()
	if err != nil || tok != json.Delim('{') {
		return c, errors.New("invalid TopSAP auth object")
	}
	fields := map[string]json.RawMessage{}
	for d.More() {
		k, err := d.Token()
		if err != nil {
			return c, errors.New("invalid auth field")
		}
		key, ok := k.(string)
		if !ok {
			return c, errors.New("invalid auth key")
		}
		var v json.RawMessage
		if err = d.Decode(&v); err != nil {
			return c, errors.New("invalid auth value")
		}
		if old, ok := fields[key]; ok && !bytes.Equal(bytes.TrimSpace(old), bytes.TrimSpace(v)) {
			return c, fmt.Errorf("conflicting auth field %q", key)
		}
		fields[key] = v
	}
	if _, err = d.Token(); err != nil {
		return c, errors.New("unterminated auth object")
	}
	if _, err = d.Token(); err != io.EOF {
		return c, errors.New("trailing auth content")
	}
	b, _ := json.Marshal(fields)
	if err = json.Unmarshal(b, &c); err != nil {
		return c, errors.New("invalid auth field type")
	}
	if raw := fields["oauth2_url"]; c.OAuthSwitch == "on" && raw != nil {
		// Keep provider URLs private even when the probe is printed as JSON.
		_ = json.Unmarshal(raw, &c.oauthURL)
	}
	if c.Version == "" {
		return c, errors.New("missing VPN version")
	}
	for _, p := range []string{c.AuthProtocol, c.DataProtocol} {
		if p != "0" && p != "1" {
			return c, errors.New("unsupported or missing TopSAP protocol")
		}
	}
	for _, p := range []string{c.AuthPort, c.DataPort} {
		if p != "" {
			n, e := strconv.Atoi(p)
			if e != nil || n < 1 || n > 65535 {
				return c, errors.New("invalid advertised port")
			}
		}
	}
	for _, v := range []string{c.Password, c.Certificate, c.TwoFactor, c.ClientCheck} {
		if v != "on" && v != "off" {
			return c, errors.New("missing or invalid auth capability")
		}
	}
	if c.MTU < 0 || c.MTU > 65535 {
		return c, errors.New("invalid MTU")
	}
	return c, nil
}

// Endpoints follows sv_init.js: international mode uses the entry port;
// national-crypto mode uses the advertised ports on the same host.
func (c AuthConfig) Endpoints(entry *url.URL) (auth, data string, err error) {
	if c.AuthProtocol != c.DataProtocol {
		return "", "", errors.New("mixed TopSAP auth/data protocols are not yet verified")
	}
	port := entry.Port()
	if port == "" {
		port = "443"
	}
	selectPort := func(protocol, advertised string) (string, error) {
		if protocol == "0" {
			return port, nil
		}
		if protocol != "1" {
			return "", errors.New("unsupported protocol")
		}
		n, e := strconv.Atoi(advertised)
		if e != nil || n < 1 || n > 65535 {
			return "", errors.New("missing or invalid national-crypto port")
		}
		return advertised, nil
	}
	ap, e := selectPort(c.AuthProtocol, c.AuthPort)
	if e != nil {
		return "", "", e
	}
	dp, e := selectPort(c.DataProtocol, c.DataPort)
	if e != nil {
		return "", "", e
	}
	return net.JoinHostPort(entry.Hostname(), ap), net.JoinHostPort(entry.Hostname(), dp), nil
}

func normalizeObjectKeys(src []byte) ([]byte, error) {
	var dst bytes.Buffer
	for i := 0; i < len(src); {
		ch := src[i]
		if ch == '"' {
			start := i
			i++
			for i < len(src) {
				if src[i] == '\\' {
					i += 2
					continue
				}
				if src[i] == '"' {
					i++
					break
				}
				i++
			}
			if i > len(src) {
				return nil, errors.New("invalid string")
			}
			dst.Write(src[start:i])
			continue
		}
		if ch == '_' || ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' {
			start := i
			i++
			for i < len(src) && (src[i] == '_' || src[i] >= 'a' && src[i] <= 'z' || src[i] >= 'A' && src[i] <= 'Z' || src[i] >= '0' && src[i] <= '9') {
				i++
			}
			j := i
			for j < len(src) && (src[j] == ' ' || src[j] == '\n' || src[j] == '\r' || src[j] == '\t') {
				j++
			}
			if j < len(src) && src[j] == ':' {
				dst.WriteByte('"')
				dst.Write(src[start:i])
				dst.WriteByte('"')
			} else {
				dst.Write(src[start:i])
			}
			continue
		}
		dst.WriteByte(ch)
		i++
	}
	return dst.Bytes(), nil
}
