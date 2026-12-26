package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/pquerna/otp/totp"
	"golang.org/x/term"
	"gopkg.in/yaml.v3"
)

// ValueSource is a reference, never the result of reading it.
type ValueSource struct {
	Env     string   `yaml:"env,omitempty"`
	File    string   `yaml:"file,omitempty"`
	Command []string `yaml:"command,omitempty,flow"`
}

func (v ValueSource) Validate() error {
	n := 0
	if v.Env != "" {
		n++
		if strings.ContainsAny(v.Env, "=\x00\r\n") {
			return errors.New("无效的环境变量名")
		}
	}
	if v.File != "" {
		n++
		if strings.ContainsRune(v.File, 0) {
			return errors.New("无效的文件路径")
		}
	}
	if v.Command != nil {
		n++
		if len(v.Command) == 0 || strings.TrimSpace(v.Command[0]) == "" {
			return errors.New("command 需要非空的程序名和参数数组")
		}
		for _, arg := range v.Command {
			if strings.ContainsRune(arg, 0) {
				return errors.New("无效的命令参数")
			}
		}
	}
	if n != 1 {
		return errors.New("请指定一种非空来源 env、file 或 command")
	}
	return nil
}

type Sources map[string]ValueSource
type ConfirmSource func(context.Context, string, string) bool

// Use the Profile schema to distinguish a source from a section or map.
// The final map key may itself contain dots (hostnames and tunnel endpoints).
func sourcePath(key string) ([]string, reflect.Type) {
	t := reflect.TypeOf(Profile{})
	var parts []string
	for key != "" {
		if t.Kind() == reflect.Pointer {
			t = t.Elem()
		}
		part, rest, _ := strings.Cut(key, ".")
		switch t.Kind() {
		case reflect.Struct:
			var next reflect.Type
			for i := 0; i < t.NumField(); i++ {
				f := t.Field(i)
				if strings.Split(f.Tag.Get("yaml"), ",")[0] == part {
					next = f.Type
					break
				}
			}
			if next == nil {
				return nil, nil
			}
			t = next
		case reflect.Map:
			part, rest, t = key, "", t.Elem()
		default:
			return nil, nil
		}
		parts = append(parts, part)
		key = rest
	}
	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t.Kind() == reflect.Struct {
		return nil, nil
	}
	return parts, t
}

func ValidSourceKey(key string) bool {
	parts, t := sourcePath(key)
	return t != nil && strings.Join(parts, ".") == key
}

// Extract only after structural validation. Never interpret data supplied by
// an external source as another source, command or YAML document.
func extractSources(n *yaml.Node, prefix string, refs Sources) error {
	if n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i < len(n.Content); i += 2 {
		k, v := n.Content[i].Value, n.Content[i+1]
		if v.Kind != yaml.MappingNode {
			continue
		}
		key := prefix + k
		_, t := sourcePath(key)
		if t == nil || (t.Kind() == reflect.Map && !mapSource(key, v)) {
			if err := extractSources(v, key+".", refs); err != nil {
				return err
			}
			continue
		}
		var src ValueSource
		if len(v.Content) != 2 || v.Decode(&src) != nil || src.Validate() != nil {
			return fmt.Errorf("%s 的来源无效，请指定 env、file 或 command 数组", key)
		}
		if _, exists := refs[key]; exists {
			return errors.New("重复的字段来源")
		}
		refs[key] = src
		if err := v.Encode(reflect.Zero(t).Interface()); err != nil {
			return err
		}
	}
	return nil
}

// A pre-existing single host named "env" or "file" is still a host.
func mapSource(key string, n *yaml.Node) bool {
	if len(n.Content) != 2 || n.Content[1].Kind == yaml.MappingNode {
		return false
	}
	if key == "network.hosts" {
		if _, err := netip.ParseAddr(n.Content[1].Value); err == nil {
			return false
		}
	}
	return slices.Contains([]string{"env", "command", "file"}, n.Content[0].Value)
}

// Encode from the editable (unresolved) copy. Reinsert omitted optional keys.
func marshalSources(p Profile, refs Sources) ([]byte, error) {
	if len(refs) == 0 {
		return yaml.Marshal(p)
	}
	var root yaml.Node
	if err := root.Encode(p); err != nil {
		return nil, err
	}
	for key, src := range refs {
		if !ValidSourceKey(key) {
			return nil, errors.New("无效的配置字段路径")
		}
		if err := src.Validate(); err != nil {
			return nil, err
		}
		parts, _ := sourcePath(key)
		node := &root
		for i, k := range parts {
			if node.Kind != yaml.MappingNode || (i > 0 && refs[strings.Join(parts[:i], ".")].present()) {
				return nil, errors.New("字段和子字段不能同时设置来源")
			}
			var child *yaml.Node
			for j := 0; j < len(node.Content); j += 2 {
				if node.Content[j].Value == k {
					child = node.Content[j+1]
					break
				}
			}
			if child == nil {
				child = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
				node.Content = append(node.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: k}, child)
			}
			node = child
		}
		if err := node.Encode(src); err != nil {
			return nil, err
		}
	}
	return yaml.Marshal(&root)
}

func (v ValueSource) present() bool { return v.Env != "" || v.File != "" || v.Command != nil }

const maxSourceSize = 64 << 10

type sourceOutput struct{ buf bytes.Buffer }

func (w *sourceOutput) Write(p []byte) (int, error) {
	if w.buf.Len()+len(p) > maxSourceSize {
		return 0, errors.New("输出过长")
	}
	return w.buf.Write(p)
}

func (v ValueSource) read(ctx context.Context, path, key string) (string, error) {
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
		if _, err := prepareUserCommand(cmd); err != nil {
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
	fmt.Fprintf(&b, "配置 %q 将读取以下来源。仅在信任配置和目标网关时允许。\n", path)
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

func (refs Sources) resolve(ctx context.Context, p *Profile, path, diagnostic string, confirm ConfirmSource, resolved map[string]string) error {
	active := Sources{}
	for k, s := range refs {
		if p.Network.Mode == "unified_socks" && k == "network.socks_listen" || p.Network.Mode != "" && p.Network.Mode != "unified_socks" && k == "network.unified_id" {
			continue
		}
		if k == spaCodeKey {
			continue
		}
		if diagnostic == "probe" && (isCredential(k) || strings.HasPrefix(k, "vpn.topsec.client_certificate.") || strings.HasPrefix(k, "network.") || strings.HasSuffix(k, ".device_id") || strings.HasPrefix(k, "vpn.easyconnect.hid.")) {
			continue
		}
		active[k] = s
	}
	if err := active.authorize(ctx, path, confirm); err != nil {
		return err
	}
	for key, s := range active {
		if isCredential(key) {
			continue
		}
		value, err := s.read(ctx, path, key)
		if err != nil {
			return err
		}
		resolved[key] = value
		if err = setSourceValue(p, key, value); err != nil {
			return fmt.Errorf("%s 的来源返回了错误的类型", key)
		}
	}
	// Resolve the switch before requesting access to a secret, including for probes.
	if src, ok := refs[spaCodeKey]; ok && p.VPN.Protocol == "atrust" && p.VPN.ATrust != nil && p.VPN.ATrust.SPAEnabled {
		if err := (Sources{spaCodeKey: src}).authorize(ctx, path, confirm); err != nil {
			return err
		}
		value, err := src.read(ctx, path, spaCodeKey)
		if err != nil {
			return err
		}
		resolved[spaCodeKey] = value
		p.VPN.ATrust.SPACode = value
	}
	return nil
}

func setSourceValue(p *Profile, key, value string) error {
	parts, t := sourcePath(key)
	v := reflect.ValueOf(p).Elem()
	for _, part := range parts {
		if v.Kind() == reflect.Pointer {
			if v.IsNil() {
				v.Set(reflect.New(v.Type().Elem()))
			}
			v = v.Elem()
		}
		if v.Kind() == reflect.Map {
			if v.IsNil() {
				v.Set(reflect.MakeMap(v.Type()))
			}
			v.SetMapIndex(reflect.ValueOf(part), reflect.ValueOf(value))
			return nil
		}
		for i := 0; i < v.NumField(); i++ {
			if strings.Split(v.Type().Field(i).Tag.Get("yaml"), ",")[0] == part {
				v = v.Field(i)
				break
			}
		}
	}
	if v.Kind() == reflect.Pointer {
		if v.IsNil() {
			v.Set(reflect.New(v.Type().Elem()))
		}
		v = v.Elem()
	}
	switch t.Kind() {
	case reflect.String:
		v.SetString(value)
	case reflect.Bool:
		if value != "true" && value != "false" {
			return errors.New("expected boolean")
		}
		v.SetBool(value == "true")
	default:
		var n yaml.Node
		if !json.Valid([]byte(value)) || yaml.Unmarshal([]byte(value), &n) != nil || validateConfigNodeValues(n.Content[0], true) != nil {
			return errors.New("expected JSON collection")
		}
		if t.Kind() == reflect.Map {
			for i := 1; i < len(n.Content[0].Content); i += 2 {
				if n.Content[0].Content[i].Tag != "!!str" {
					return errors.New("expected string values")
				}
			}
		}
		return json.Unmarshal([]byte(value), v.Addr().Interface())
	}
	return nil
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
			value, err := s.read(ctx, c.profilePath, key)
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
				value, err = src.read(ctx, c.profilePath, key)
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
	if c.sources["vpn.password"].present() {
		mask(c.Password)
	}
	if c.sources["vpn.username"].present() {
		mask(c.Username)
	}
	if msg != err.Error() {
		return &sourceError{err, msg}
	}
	return err
}
