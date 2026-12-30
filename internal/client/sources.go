package client

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/pquerna/otp/totp"
	"golang.org/x/term"

	"uneasyconnect/internal/config"
)

type ValueSource = config.ValueSource
type Sources config.Sources
type ConfirmSource func(context.Context, string, string) bool

func ValidSourceKey(key string) bool { return config.ValidSourceKey(key) }
func marshalSources(p Profile, refs Sources) ([]byte, error) {
	return config.Encode(config.Profile(p), config.Sources(refs))
}
func setSourceValue(p *Profile, key, value string) error {
	return config.SetSourceValue((*config.Profile)(p), key, value)
}

const maxSourceSize = 64 << 10

type sourceOutput struct{ buf bytes.Buffer }

func (w *sourceOutput) Write(p []byte) (int, error) {
	if w.buf.Len()+len(p) > maxSourceSize {
		return 0, errors.New("输出过长")
	}
	return w.buf.Write(p)
}

func readSource(ctx context.Context, v ValueSource, path, key string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	var value string
	switch {
	case v.Env != "":
		value = os.Getenv(v.Env)
	case v.File != "":
		name := v.File
		if !filepath.IsAbs(name) {
			name = filepath.Join(filepath.Dir(path), name)
		}
		info, e := os.Stat(name)
		if e != nil || !info.Mode().IsRegular() {
			return "", fmt.Errorf("%s 来源文件不可用", key)
		}
		f, e := os.Open(name)
		if e != nil {
			return "", fmt.Errorf("%s 来源文件无法打开", key)
		}
		defer f.Close()
		data, e := io.ReadAll(io.LimitReader(f, maxSourceSize+1))
		if e != nil {
			return "", fmt.Errorf("%s 来源文件读取失败", key)
		}
		value = string(data)
	case len(v.Command) > 0:
		timed, cancel := context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
		cmd := exec.CommandContext(timed, v.Command[0], v.Command[1:]...)
		cmd.WaitDelay = time.Second
		if err := prepareUserCommand(cmd); err != nil {
			return "", fmt.Errorf("%s 无法设置命令执行权限", key)
		}
		var out sourceOutput
		cmd.Stdout = &out
		if err := cmd.Run(); err != nil {
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			if timed.Err() != nil {
				return "", fmt.Errorf("%s 外部命令超时", key)
			}
			return "", fmt.Errorf("%s 外部命令执行失败，请检查程序和授权", key)
		}
		value = out.buf.String()
	}
	if len(value) > maxSourceSize || !utf8.ValidString(value) || strings.ContainsRune(value, 0) {
		return "", fmt.Errorf("%s 来源内容无效或超过 64 KiB", key)
	}
	if v.Env == "" {
		value = strings.TrimRight(value, "\r\n")
	}
	if value == "" {
		return "", fmt.Errorf("%s 未能获取非空值", key)
	}
	return value, nil
}

func (refs Sources) authorize(ctx context.Context, path string, confirm ConfirmSource) error {
	var keys []string
	for k, s := range refs {
		if len(s.Command) > 0 || confirm != nil {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return nil
	}
	slices.Sort(keys)
	var b strings.Builder
	fmt.Fprintf(&b, "配置 %q 将读取以下来源。仅在信任配置和目标 VPN 服务器时允许。\n", path)
	for _, k := range keys {
		s := refs[k]
		switch {
		case len(s.Command) > 0:
			fmt.Fprintf(&b, "\n%q 执行 %q", k, s.Command)
		case s.Env != "":
			fmt.Fprintf(&b, "\n%q 环境变量 %q", k, s.Env)
		default:
			fmt.Fprintf(&b, "\n%q 文件 %q", k, s.File)
		}
	}
	if confirm != nil {
		approved := confirm(ctx, path, b.String())
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if approved {
			return nil
		}
		return errors.New("已取消读取配置来源")
	} else if fd := int(os.Stdin.Fd()); term.IsTerminal(fd) {
		ok, err := terminalConfirm(ctx, fd, b.String(), "允许本次连接执行以上命令？")
		if err != nil {
			return err
		}
		if ok {
			return ctx.Err()
		}
	}
	return errors.New("未获授权读取配置来源，外部命令需要交互确认")
}

// Select dependencies before authorizing any optional commands. Credentials
// are authorized here but are still read only at login or an OTP challenge.
func (refs Sources) resolve(ctx context.Context, p *Profile, path, diagnostic string, confirm ConfirmSource, resolved map[string]string) error {
	read := func(keys ...string) error {
		group := Sources{}
		for _, key := range keys {
			if source, ok := refs[key]; ok {
				group[key] = source
			}
		}
		if err := group.authorize(ctx, path, confirm); err != nil {
			return err
		}
		for _, key := range keys {
			src, ok := group[key]
			if !ok || isCredential(key) {
				continue
			}
			value, err := readSource(ctx, src, path, key)
			if err != nil {
				return err
			}
			if err = setSourceValue(p, key, value); err != nil {
				return fmt.Errorf("%s 的来源返回了错误的类型", key)
			}
			resolved[key] = value
		}
		return nil
	}
	selectors := []string{"vpn.protocol", "connection.transport", "connection.use_proxy"}
	if diagnostic == "" {
		selectors = append(selectors, "network.mode")
	}
	if err := read(selectors...); err != nil {
		return err
	}
	routed := diagnostic == "routes" || diagnostic == "" && (p.VPN.Protocol == "ssh" || p.Network.Mode == "tun" || p.Network.Mode == "unified_socks")
	network := routed || diagnostic == "check" || diagnostic == "" && p.Network.Mode == "socks"
	selectors = []string{"vpn." + p.VPN.Protocol + ".login_method"}
	if p.VPN.Protocol == "atrust" {
		selectors = append(selectors, "vpn.atrust.spa_enabled")
	}
	if routed {
		selectors = append(selectors, "network.routes.mode")
	}
	if network {
		selectors = append(selectors, "network.dns.mode")
	}
	if err := read(selectors...); err != nil {
		return err
	}
	var keys []string
	for key := range refs {
		if _, ok := resolved[key]; ok {
			continue
		}
		if diagnostic == "probe" && (isCredential(key) || strings.HasPrefix(key, "vpn.topsec.client_certificate.") || strings.HasSuffix(key, ".device_id") || strings.HasPrefix(key, "vpn.easyconnect.hid.")) {
			continue
		}
		if !sourceActive(*p, key, diagnostic, routed, network) {
			continue
		}
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return read(keys...)
}

func sourceActive(p Profile, k, diagnostic string, routed, network bool) bool {
	switch k {
	case "network.mode", "network.dns.mode", "network.routes.mode":
		return false // selectors already handled
	case "network.socks_listen":
		return diagnostic == "" && p.Network.Mode == "socks"
	case "network.unified_id":
		return diagnostic == "" && routed
	case "network.routes.include":
		return routed && p.Network.Routes.Mode == "manual"
	case "network.routes.exclude":
		return routed
	case "network.dns.servers":
		return network && p.Network.DNS.Mode == "manual"
	case "network.dns.domains":
		return routed && (p.Network.DNS.Mode == "auto" || p.Network.DNS.Mode == "manual")
	case "connection.proxy_url":
		return p.Connection.Transport == "socks5" || p.Connection.Transport == "" && p.Connection.UseProxy
	case spaCodeKey:
		return p.VPN.Protocol == "atrust" && p.VPN.ATrust != nil && p.VPN.ATrust.SPAEnabled
	}
	if strings.HasPrefix(k, "network.") {
		return network
	}
	if strings.HasPrefix(k, "connection.ssh.") {
		return p.Connection.Transport == "ssh" || p.VPN.Protocol == "ssh"
	}
	for _, proto := range []string{"topsec", "atrust", "easyconnect"} {
		if strings.HasPrefix(k, "vpn."+proto+".") && p.VPN.Protocol != proto {
			return false
		}
	}
	return true
}

func isCredential(k string) bool {
	switch k {
	case "vpn.username", "vpn.password", "vpn.totp_secret", "vpn.totp_code", "vpn.easyconnect.totp_secret":
		return true
	}
	return false
}

func (c *Config) loginValues(ctx context.Context) error {
	for _, key := range []string{"vpn.username", "vpn.password"} {
		if key == "vpn.password" && c.externalPassword || key == "vpn.username" && c.externalUsername {
			continue
		}
		if s, ok := c.sources[key]; ok {
			value, err := readSource(ctx, s, c.profilePath, key)
			if err != nil {
				return err
			}
			if key == "vpn.username" {
				c.Username = value
			} else {
				c.Password = value
			}
		}
	}
	return nil
}

func (c *Config) otpProvider() func(context.Context) (string, error) {
	for _, key := range []string{"vpn.totp_code", "vpn.totp_secret", "vpn.easyconnect.totp_secret"} {
		src, ok := c.sources[key]
		if !ok && (key != "vpn.totp_code" || c.totpCode == "") {
			continue
		}
		return func(ctx context.Context) (string, error) {
			value := c.totpCode
			if ok {
				var err error
				value, err = readSource(ctx, src, c.profilePath, key)
				if err != nil {
					return "", err
				}
			}
			if key == "vpn.totp_code" {
				if len(value) != 6 || strings.Trim(value, "0123456789") != "" {
					return "", errors.New("vpn.totp_code 需要六位数字")
				}
				return value, nil
			}
			secret, err := parseTOTPSecret(value)
			if err != nil {
				return "", err
			}
			return totp.GenerateCode(secret, time.Now())
		}
	}
	return nil
}

// An underlying transport error may include a URL or a path. Preserve its
// type for retry and certificate handling while keeping it out of session logs.
type sourceError struct {
	cause   error
	message string
}

func (e *sourceError) Error() string { return e.message }
func (e *sourceError) Unwrap() error { return e.cause }

func (c *Config) maskSourceError(err error) error {
	if err == nil || len(c.sources) == 0 && c.spaCode == "" {
		return err
	}
	msg := err.Error()
	mask := func(v string) {
		if v != "" {
			msg = strings.ReplaceAll(msg, v, "[已隐藏]")
		}
	}
	for k, v := range c.resolved {
		mask(v)
		if k == "vpn.server" || k == "connection.proxy_url" {
			if addr, e := url.Parse(v); e == nil {
				mask(addr.Hostname())
			}
		}
	}
	mask(c.spaCode)
	if c.sources["vpn.password"].Present() {
		mask(c.Password)
	}
	if c.sources["vpn.username"].Present() {
		mask(c.Username)
	}
	if msg != err.Error() {
		return &sourceError{err, msg}
	}
	return err
}
