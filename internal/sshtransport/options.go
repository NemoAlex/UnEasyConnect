package sshtransport

import (
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"
)

type settings struct {
	aliveInterval, connectTimeout time.Duration
	aliveCount, attempts          int
	noTCPKeepAlive                bool
	authOrder                     []string
}

func defaultSettings() settings {
	return settings{aliveInterval: 30 * time.Second, aliveCount: 3, attempts: 1}
}

func (s *settings) setConnectionOption(key, value string) bool {
	switch key {
	case "tcpkeepalive":
		switch strings.ToLower(value) {
		case "yes", "transport", "all":
		case "no":
			s.noTCPKeepAlive = true
		default:
			return false
		}
	case "serveraliveinterval", "connecttimeout":
		d, ok := sshDuration(value)
		if !ok {
			return false
		}
		if key == "serveraliveinterval" {
			s.aliveInterval = d
		} else {
			s.connectTimeout = d
		}
	case "serveralivecountmax", "connectionattempts":
		n, err := strconv.ParseUint(value, 10, 31)
		if err != nil {
			return false
		}
		if key == "connectionattempts" {
			if n == 0 {
				return false
			}
			s.attempts = int(n)
		} else {
			s.aliveCount = int(n)
		}
	default:
		return false
	}
	return true
}

// SSH uses integer seconds and combinations such as 1m30s. Bound the
// seconds before converting to time.Duration, including on 32-bit systems.
func sshDuration(value string) (time.Duration, bool) {
	if strings.EqualFold(value, "none") {
		return 0, true
	}
	if value == "" {
		return 0, false
	}
	var total uint64
	for value != "" {
		i := 0
		for i < len(value) && value[i] >= '0' && value[i] <= '9' {
			i++
		}
		n, err := strconv.ParseUint(value[:i], 10, 31)
		if err != nil {
			return 0, false
		}
		value = value[i:]
		if value != "" {
			switch value[0] {
			case 's', 'S':
			case 'm', 'M':
				n *= 60
			case 'h', 'H':
				n *= 3600
			case 'd', 'D':
				n *= 86400
			case 'w', 'W':
				n *= 604800
			default:
				return 0, false
			}
			value = value[1:]
		}
		total += n
		if total > 1<<31-1 {
			return 0, false
		}
	}
	return time.Duration(total) * time.Second, true
}

func (h *hop) configureAuth(values map[string]string) error {
	preferred := values["preferredauthentications"]
	// A password-only profile should not offer all the user's agent keys
	// unless a configured authentication order requests them.
	if preferred == "" && h.password != "" && len(h.identities) == 0 && values["passwordauthentication"] != "no" {
		preferred = "password"
	}
	for _, method := range strings.Split(first(preferred, "publickey,password"), ",") {
		if method == "password" && values["passwordauthentication"] == "no" ||
			method == "publickey" && values["pubkeyauthentication"] == "no" {
			continue
		}
		if !slices.Contains(h.authOrder, method) {
			h.authOrder = append(h.authOrder, method)
		}
	}
	if len(h.authOrder) == 0 {
		return errors.New("SSH Config 未允许可用的认证方式，请检查 PreferredAuthentications、PasswordAuthentication 和 PubkeyAuthentication")
	}
	if !slices.Contains(h.authOrder, "password") {
		h.password = ""
	}
	return nil
}

// Only settings unrelated to routing, identity and trust belong here.
// IgnoreUnknown may name these settings, never an arbitrary pattern.
func auxiliaryOption(key string) string {
	switch key {
	case "requesttty", "escapechar", "enableescapecommandline", "stdinnull", "sendenv", "setenv",
		"obscurekeystroketiming", "loglevel", "logverbose", "syslogfacility", "visualhostkey",
		"fingerprinthash", "hashknownhosts", "streamlocalbindmask", "streamlocalbindunlink",
		"forwardx11timeout", "forwardx11trusted", "xauthlocation", "tunneldevice":
		return "silent"
	case "usekeychain", "addkeystoagent", "controlmaster", "controlpath", "controlpersist",
		"compression", "forkafterauthentication", "ipqos":
		return "debug"
	}
	return ""
}

func validAuxiliary(key string, fields []string) bool {
	value := strings.ToLower(fields[0])
	switch key {
	case "sendenv", "logverbose":
		return true
	case "setenv":
		for _, field := range fields {
			if strings.IndexByte(field, '=') < 1 {
				return false
			}
		}
		return true
	case "ipqos":
		return len(fields) <= 2
	case "addkeystoagent":
		if len(fields) == 2 && value == "confirm" {
			_, ok := sshDuration(fields[1])
			return ok
		}
	}
	if len(fields) != 1 {
		return false
	}
	switch key {
	case "usekeychain", "compression", "forkafterauthentication", "enableescapecommandline",
		"stdinnull", "visualhostkey", "hashknownhosts", "streamlocalbindunlink", "forwardx11trusted":
		return value == "yes" || value == "no"
	case "controlmaster":
		return slices.Contains([]string{"yes", "no", "auto", "ask", "autoask"}, value)
	case "addkeystoagent", "controlpersist":
		_, ok := sshDuration(value)
		return ok || value == "yes" || value == "no" || key == "addkeystoagent" && (value == "ask" || value == "confirm")
	case "requesttty":
		return slices.Contains([]string{"yes", "no", "auto", "force"}, value)
	case "forwardx11timeout":
		_, ok := sshDuration(value)
		return ok
	case "streamlocalbindmask":
		_, err := strconv.ParseUint(value, 8, 9)
		return err == nil
	case "fingerprinthash":
		return value == "md5" || value == "sha256"
	}
	return true
}
