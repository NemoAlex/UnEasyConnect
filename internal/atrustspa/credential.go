package atrustspa

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// CodeForGateway accepts a typed security code or the documented
// loginAddress/spaSecret pair. The address is a constraint, never a redirect.
func CodeForGateway(target, raw string) (string, error) {
	code := strings.TrimSpace(raw)
	if code == "" {
		return "", errors.New("请输入安全码")
	}
	if strings.HasPrefix(code, "{") {
		address, secret, err := readCodePair(code)
		if err != nil {
			return "", err
		}
		if gateway := GatewayAuthority(address); gateway == "" || gateway != strings.ToLower(target) {
			return "", errors.New("SPA 安全码绑定的 VPN 服务器地址或端口与当前配置不一致")
		}
		code = secret
	}
	for _, ch := range code {
		if ch != '-' && !(ch >= '0' && ch <= '9') && !(ch >= 'A' && ch <= 'Z') && !(ch >= 'a' && ch <= 'z') {
			return "", errInvalidSPACode
		}
	}
	if len(code) == 10 && ActivationID(code) == "" {
		return "", errInvalidSPACode
	}
	if _, err := spaGenerateTOTPAt(code, time.Now()); err != nil {
		return "", errInvalidSPACode
	}
	return code, nil
}

// Reject duplicate fields, unknown envelopes and trailing values. A malformed
// or encrypted QR payload must never fall through as a literal credential.
func readCodePair(raw string) (string, string, error) {
	d := json.NewDecoder(strings.NewReader(raw))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return "", "", errInvalidSPACode
	}
	var address, secret string
	for d.More() {
		k, err := d.Token()
		if err != nil {
			return "", "", errInvalidSPACode
		}
		var v string
		if d.Decode(&v) != nil || v == "" {
			return "", "", errInvalidSPACode
		}
		switch {
		case k == "loginAddress" && address == "":
			address = v
		case k == "spaSecret" && secret == "":
			secret = v
		default:
			return "", "", errInvalidSPACode
		}
	}
	if t, err := d.Token(); err != nil || t != json.Delim('}') || address == "" || secret == "" {
		return "", "", errInvalidSPACode
	}
	if _, err := d.Token(); err != io.EOF {
		return "", "", errInvalidSPACode
	}
	return address, secret, nil
}

// GatewayAuthority returns the host and effective port for an HTTPS login
// address. Invalid or incomplete editor input has no credential scope.
func GatewayAuthority(address string) string {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Hostname() == "" ||
		strings.HasSuffix(u.Host, ":") || strings.ContainsAny(address, "?#") ||
		(u.EscapedPath() != "" && u.EscapedPath() != "/") {
		return ""
	}
	port := 443
	if u.Port() != "" {
		port, err = strconv.Atoi(u.Port())
		if err != nil || port < 1 || port > 65535 {
			return ""
		}
	}
	return net.JoinHostPort(strings.ToLower(u.Hostname()), strconv.Itoa(port))
}
