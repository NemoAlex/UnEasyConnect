// Package sshtransport provides the same TCP-only SSH path for VPN uplinks
// and standalone SSH profiles. It never starts an external command.
package sshtransport

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/user"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"uneasyconnect/internal/config"
)

type hop struct {
	settings
	host, port, username, password, passphrase, fingerprint string
	identities                                              []string
	known                                                   string
	noAgent, identitiesOnly, strict                         bool
}

func (h hop) address() string { return net.JoinHostPort(h.host, h.port) }

type Plan struct {
	Trusted        map[string]string // Explicitly approved for this connection and its retries.
	IgnoredOptions []string          // Recognized names only, never include arguments in diagnostics.
	hops           []hop
	home           string
}

func (p Plan) Username() string { return p.hops[len(p.hops)-1].username }

func ValidHost(s string) bool {
	if net.ParseIP(s) != nil {
		return true
	}
	return s != "" && !strings.HasPrefix(s, "-") && !strings.ContainsAny(s, " \t\r\n\x00/\\;&|$`<>\"'():@,*!?[]%")
}

func expand(home, s string) string {
	if strings.HasPrefix(s, "~/") || strings.HasPrefix(s, `~\`) {
		return filepath.Join(home, s[2:])
	}
	return s
}

func Resolve(o config.SSHOptions) (Plan, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return Plan{}, err
	}
	name := os.Getenv("USER")
	if u, e := user.Current(); e == nil {
		name = u.Username
		if u.Uid == "0" && os.Getenv("SUDO_UID") != "" {
			u, e = user.LookupId(os.Getenv("SUDO_UID"))
			if e != nil {
				return Plan{}, e
			}
			home, name = u.HomeDir, u.Username
		}
	}
	if i := strings.LastIndexByte(name, '\\'); i >= 0 {
		name = name[i+1:]
	}
	return resolve(o, home, name)
}

func resolve(o config.SSHOptions, home, name string) (Plan, error) {
	p := Plan{home: home}
	file := expand(home, o.ConfigFile)
	optional := file == ""
	if optional {
		file = filepath.Join(home, ".ssh", "config")
	}
	seen := map[string]bool{}
	var add func(config.SSHOptions, bool) error
	add = func(s config.SSHOptions, follow bool) error {
		if !ValidHost(s.Host) {
			return errors.New("SSH 主机名或别名无效")
		}
		alias := strings.ToLower(s.Host)
		if seen[alias] || len(seen) >= 32 {
			return errors.New("SSH ProxyJump 循环或超过 32 层")
		}
		seen[alias] = true
		r := reader{home: home, alias: alias, values: map[string]string{}, active: true, settings: defaultSettings()}
		if s.KnownHostsFile == "" {
			s.KnownHostsFile = o.KnownHostsFile
		}
		if err := r.read(file, optional, 0); err != nil {
			return err
		}
		for _, key := range r.ignored {
			if !slices.Contains(p.IgnoredOptions, key) {
				p.IgnoredOptions = append(p.IgnoredOptions, key)
			}
		}
		v := r.values
		h := hop{
			settings: r.settings,
			host:     first(v["hostname"], s.Host), port: first(s.Port, v["port"], "22"),
			username: first(s.Username, v["user"], name), password: s.Password,
			passphrase: s.Passphrase, fingerprint: s.Fingerprint,
			noAgent: v["identityagent"] == "none", identitiesOnly: v["identitiesonly"] == "yes",
			strict: v["stricthostkeychecking"] == "yes" || v["batchmode"] == "yes",
		}
		h.host = strings.ReplaceAll(h.host, "%h", s.Host)
		n, e := strconv.ParseUint(h.port, 10, 16)
		if e != nil || n == 0 || !ValidHost(h.host) || strings.TrimSpace(h.username) == "" {
			return fmt.Errorf("SSH %s 的主机、端口或用户名无效", s.Host)
		}
		h.port = strconv.Itoa(int(n))
		h.known = first(s.KnownHostsFile, v["userknownhostsfile"], "~/.ssh/known_hosts")
		h.identities = r.keys
		if s.IdentityFile != "" {
			h.identities = []string{s.IdentityFile}
		}
		if err := h.configureAuth(v); err != nil {
			return err
		}
		if jump := v["proxyjump"]; follow && jump != "" && !strings.EqualFold(jump, "none") {
			for i, part := range strings.Split(jump, ",") {
				j, err := parseJump(part)
				if err != nil {
					return err
				}
				// A comma-separated chain supplies the preceding hops explicitly.
				if err = add(j, i == 0); err != nil {
					return err
				}
			}
		}
		p.hops = append(p.hops, h)
		return nil
	}
	err := add(o, true)
	return p, err
}
func first(values ...string) string {
	for _, s := range values {
		if s != "" {
			return s
		}
	}
	return ""
}

func parseJump(s string) (config.SSHOptions, error) {
	var j config.SSHOptions
	u, e := url.Parse("ssh://" + strings.TrimPrefix(s, "ssh://"))
	if e != nil || u.Hostname() == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || strings.HasSuffix(u.Host, ":") {
		return j, errors.New("SSH ProxyJump 地址无效")
	}
	if _, ok := u.User.Password(); ok {
		return j, errors.New("ProxyJump 不支持在地址中填写密码")
	}
	j.Host, j.Username, j.Port = u.Hostname(), u.User.Username(), u.Port()
	return j, nil
}

// Host sections are evaluated per hop in file order. Only IdentityFile
// accumulates. Unsupported active directives must never silently change a route.
type reader struct {
	settings
	ignored     []string
	home, alias string
	values      map[string]string
	keys        []string
	active      bool
	files       int
}

func (r *reader) read(file string, optional bool, depth int) error {
	r.files++
	if depth > 16 || r.files > 256 {
		return errors.New("SSH Include 循环或文件过多")
	}
	f, err := os.Open(file)
	if err != nil {
		if optional && os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("读取 SSH Config 失败: %w", err)
	}
	defer f.Close()
	scan := bufio.NewScanner(f)
	for line := 1; scan.Scan(); line++ {
		s := strings.TrimSpace(scan.Text())
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		i := strings.IndexAny(s, " \t=")
		if i < 1 {
			return fmt.Errorf("SSH Config %s:%d 格式错误", file, line)
		}
		key := strings.ToLower(s[:i])
		if !r.active && key != "host" && key != "match" {
			continue
		}
		args := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(s[i:]), "="))
		if err := r.directive(key, s[:i], args, depth); err != nil {
			return fmt.Errorf("%w (SSH Config %s:%d)", err, file, line)
		}
	}
	return scan.Err()
}

func (r *reader) directive(key, label, s string, depth int) error {
	unsupported := fmt.Errorf("内置 SSH 不支持 %s，请调整 SSH Config", label)
	if key == "proxycommand" {
		return fmt.Errorf("%w。建议使用 ProxyJump 代替。", unsupported)
	}
	if key == "match" {
		return unsupported
	}
	fields, err := words(s)
	if err != nil || len(fields) == 0 {
		return fmt.Errorf("SSH %s 参数无效", label)
	}
	switch key {
	case "host":
		r.active = false
		for _, pat := range fields {
			neg := strings.HasPrefix(pat, "!")
			match, e := path.Match(strings.ToLower(strings.TrimPrefix(pat, "!")), r.alias)
			if e != nil {
				return e
			}
			if match {
				r.active = !neg
				if neg {
					break
				}
			}
		}
		return nil
	case "include":
		for _, pattern := range fields {
			pattern = expand(r.home, pattern)
			if !filepath.IsAbs(pattern) {
				pattern = filepath.Join(r.home, ".ssh", pattern)
			}
			files, e := filepath.Glob(pattern)
			if e != nil {
				return e
			}
			for _, file := range files {
				if err := r.read(file, false, depth+1); err != nil {
					return err
				}
				r.active = true
			}
		}
		return nil
	}
	if kind := auxiliaryOption(key); kind != "" {
		if !validAuxiliary(key, fields) {
			return fmt.Errorf("SSH %s 参数无效", label)
		}
		if kind == "debug" && r.values[key] == "" && !strings.EqualFold(fields[0], "no") {
			r.ignored = append(r.ignored, key)
		}
		r.values[key] = fields[0]
		return nil
	}
	if len(fields) != 1 || fields[0] == "" {
		return unsupported
	}
	value := fields[0]
	switch key {
	case "identityfile":
		r.keys = append(r.keys, value)
		return nil
	case "hostname", "user", "port", "proxyjump", "userknownhostsfile":
	case "identitiesonly", "batchmode", "passwordauthentication", "pubkeyauthentication":
		value = strings.ToLower(value)
		if value != "yes" && value != "no" {
			return unsupported
		}
	case "identityagent":
		if !strings.EqualFold(value, "none") {
			return unsupported
		}
		value = "none"
	case "stricthostkeychecking":
		value = strings.ToLower(value)
		if value != "yes" && value != "ask" {
			return unsupported
		}
	case "forwardagent", "forwardx11", "tunnel", "permitlocalcommand", "proxyusefdpass",
		"enablesshkeysign", "hostbasedauthentication", "kbdinteractiveauthentication",
		"gssapiauthentication", "gssapidelegatecredentials", "updatehostkeys",
		"clearallforwardings", "exitonforwardfailure", "gatewayports":
		if !strings.EqualFold(value, "no") {
			return unsupported
		}
	case "sessiontype":
		if !strings.EqualFold(value, "none") {
			return unsupported
		}
	case "numberofpasswordprompts":
		// We never prompt for a password. Zero must not silently allow a supplied one.
		if n, err := strconv.ParseUint(value, 10, 31); err != nil || n == 0 {
			return unsupported
		}
	case "hostkeyalgorithms", "pubkeyacceptedalgorithms":
		// Already in x/crypto/ssh's host-key and RSA signer lists. Do not
		// rewrite either list or silently discard any algorithm restrictions.
		if value != "+ssh-rsa" {
			return unsupported
		}
	case "ignoreunknown":
		for _, name := range strings.Split(value, ",") {
			if auxiliaryOption(strings.ToLower(name)) == "" {
				return unsupported
			}
		}
	case "preferredauthentications":
		for _, method := range strings.Split(value, ",") {
			if method != "publickey" && method != "password" {
				return unsupported
			}
		}
	case "tcpkeepalive", "serveraliveinterval", "serveralivecountmax", "connecttimeout", "connectionattempts":
		if r.values[key] == "" && !r.setConnectionOption(key, value) {
			return fmt.Errorf("SSH %s 参数无效", label)
		}
	default:
		return unsupported
	}
	if r.values[key] == "" {
		r.values[key] = value
	}
	return nil
}

// Preserve Windows path separators and quoted spaces without shell expansion.
func words(s string) ([]string, error) {
	var fields []string
	var b strings.Builder
	var quote rune
	for _, c := range s {
		if quote != 0 {
			if c == quote {
				quote = 0
			} else {
				b.WriteRune(c)
			}
			continue
		}
		if c == '#' && b.Len() == 0 {
			break
		}
		switch c {
		case '"', '\'':
			quote = c
		case ' ', '\t':
			if b.Len() > 0 {
				fields = append(fields, b.String())
				b.Reset()
			}
		default:
			b.WriteRune(c)
		}
	}
	if quote != 0 {
		return nil, errors.New("未闭合引号")
	}
	if b.Len() > 0 {
		fields = append(fields, b.String())
	}
	return fields, nil
}
