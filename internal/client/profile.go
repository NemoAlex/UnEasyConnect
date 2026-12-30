package client

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"

	"uneasyconnect/internal/protocol"
)

// ProfileFile keeps a revision so a stale editor cannot silently replace an external edit.
type ProfileFile struct {
	Sources Sources
	Profile
	Path     string
	revision [32]byte
}

func OpenProfile(path string) (ProfileFile, error) {
	var file ProfileFile
	data, err := readProfile(path)
	if err != nil {
		return file, err
	}
	file.Profile, file.Sources, err = decodeProfile(data)
	if err != nil {
		return file, err
	}
	if file.Sources.deferred() {
		if err := file.Sources.validateKnown(file.Profile, path, false); err != nil {
			return file, err
		}
	} else {
		cfg, err := normalizeProfile(file.Profile, file.Sources, path, "probe", "", false)
		if err != nil {
			return file, err
		}
		file.normalize(cfg)
	}
	file.Path = path
	file.revision = sha256.Sum256(data)
	return file, nil
}

func (file *ProfileFile) normalize(cfg Config) {
	file.VPN.TOTPSecret = cfg.TOTPSecret
	if ec := file.VPN.EasyConnect; ec != nil {
		ec.TOTPSecret = ""
	}
	// A validated profile with an empty HID block uses automatic detection.
	if ec := file.VPN.EasyConnect; ec != nil && ec.HID != nil && strings.TrimSpace(ec.HID.ID) == "" {
		ec.HID = nil
	}
}

// Never execute or read sources merely to edit a profile. Fields whose
// types affect routing and authentication are checked once resolved.
func (refs Sources) deferred() bool {
	for k := range refs {
		if !isCredential(k) {
			return true
		}
	}
	return false
}

func (f *ProfileFile) Save(path string) error {
	if !filepath.IsAbs(path) {
		return errors.New("请填写配置文件的绝对路径")
	}
	if ext := strings.ToLower(filepath.Ext(path)); ext != ".yaml" && ext != ".yml" {
		return errors.New("配置文件名须以 .yaml 或 .yml 结尾")
	}
	edited := f.Profile
	// Drop only a literal code on explicit save. An external switch is
	// unresolved in the editor. Preserve its value and all source bindings.
	// Copy the nested options so a failed save leaves the draft intact.
	if at := edited.VPN.ATrust; at != nil && !at.SPAEnabled && at.SPACode != "" && !f.Sources["vpn.atrust.spa_enabled"].Present() {
		clean := *at
		clean.SPACode = ""
		edited.VPN.ATrust = &clean
	}
	data, err := marshalSources(edited, f.Sources)
	if err != nil {
		return err
	}
	profile, refs, err := decodeProfile(data)
	if err != nil {
		return err
	}
	if refs.deferred() {
		if err := refs.validateKnown(profile, path, true); err != nil {
			return err
		}
	} else {
		cfg, err := normalizeProfile(profile, refs, path, "", "", false)
		if err != nil {
			return err
		}
		if _, err = cfg.loadTLSFiles(&protocol.Options{}); err != nil {
			return err
		}
		profile.VPN.TOTPSecret = cfg.TOTPSecret
		if ec := profile.VPN.EasyConnect; ec != nil {
			ec.TOTPSecret = ""
		}
		data, err = marshalSources(profile, refs)
		if err != nil {
			return err
		}
	}
	if err = f.writeProfile(path, data); err != nil {
		return err
	}
	f.Profile, f.Sources = profile, refs
	return nil
}

type profileEdit struct {
	keys []string
	edit func(string) string
}

func (cfg *Config) canRememberDomain() bool {
	// Diagnostic commands and dynamic gateways must not pin a selection
	// to a profile that could belong to another gateway on its next use.
	return cfg.ATrustDomain == "" && !cfg.domainPinned && cfg.fixedDomainSource()
}

func (cfg *Config) fixedDomainSource() bool {
	return cfg.Protocol == "atrust" && cfg.profilePath != "" &&
		(cfg.Mode == "connect" || cfg.Mode == "socks" || cfg.Mode == "unified_socks" || cfg.Mode == "web") &&
		!cfg.sources["vpn.atrust.auth_domain"].Present() && !cfg.sources["vpn.server"].Present() &&
		!cfg.sources["vpn.protocol"].Present() && !cfg.sources["vpn.atrust.login_method"].Present()
}

func (cfg *Config) saveLoginDomain(out io.Writer) {
	domain := cfg.ATrustDomain
	before := cfg.revision
	edit := profileEdit{[]string{"vpn", "atrust", "auth_domain"}, func(string) string { return domain }}
	file, err := cfg.updateProfileFields([]profileEdit{edit}, func(saved Config) error {
		if saved.ATrustDomain != domain || saved.Server != cfg.Server || saved.ATrustMethod != cfg.ATrustMethod {
			return errors.New("认证域与当前登录配置不匹配")
		}
		return nil
	})
	if err != nil {
		const message = "认证域仅用于本次连接，未能保存。请检查配置文件是否可写或已被修改。"
		fmt.Fprintln(out, message)
		if cfg.session != nil && cfg.session.manager.OnDomainSaveError != nil {
			cfg.session.manager.OnDomainSaveError(cfg.profilePath, message)
		}
		return
	}
	fmt.Fprintln(out, "已记住认证域")
	if cfg.session != nil && cfg.session.manager.OnDomainSaved != nil {
		path, after := file.Path, file.revision
		cfg.session.manager.OnDomainSaved(func(editor *ProfileFile) bool {
			// Never advance a stale editor past unrelated changes on disk.
			if editor.Path != path || editor.revision != before {
				return false
			}
			if editor.VPN.ATrust == nil {
				editor.VPN.ATrust = &ATrustOptions{}
			}
			editor.VPN.ATrust.AuthDomain = domain
			editor.revision = after
			return true
		})
	}
}

// Apply related changes (such as a new username and password) to a single
// revision. Never leave just one of them written after a conflict or failure.
func (cfg *Config) updateProfileFields(edits []profileEdit, validate func(Config) error) (ProfileFile, error) {
	var file ProfileFile
	data, err := os.ReadFile(cfg.profilePath)
	if err != nil {
		return file, err
	}
	if sha256.Sum256(data) != cfg.revision {
		return file, errors.New("连接期间配置文件已被修改")
	}
	var doc yaml.Node
	if err = yaml.Unmarshal(data, &doc); err != nil {
		return file, err
	}
	for _, change := range edits {
		node := doc.Content[0]
		for depth, key := range change.keys {
			if cfg.sources[strings.Join(change.keys[:depth+1], ".")].Present() {
				return file, errors.New("不能覆盖外部配置来源")
			}
			var child *yaml.Node
			for i := 0; i < len(node.Content); i += 2 {
				if node.Content[i].Value == key {
					child = node.Content[i+1]
					break
				}
			}
			if child == nil {
				child = &yaml.Node{Kind: yaml.MappingNode}
				node.Content = append(node.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, child)
			}
			node = child
		}
		node.SetString(change.edit(node.Value))
	}
	data, err = yaml.Marshal(&doc)
	if err != nil {
		return file, err
	}
	file.Profile, file.Sources, err = decodeProfile(data)
	if err != nil {
		return file, err
	}
	raw := file.Profile
	// Reuse the snapshot instead of invoking external commands during a write.
	if len(cfg.resolved) > 0 {
		// Decode a separate copy so resolved map entries and pointers never
		// reach the editor or the persisted document.
		raw, _, err = decodeProfile(data)
		if err != nil {
			return file, err
		}
		for key, value := range cfg.resolved {
			if err = setSourceValue(&raw, key, value); err != nil {
				return file, errors.New("无法验证动态配置")
			}
		}
	}
	next, err := normalizeProfile(raw, file.Sources, cfg.profilePath, "probe", "", false)
	if err != nil {
		return file, err
	}
	if err = validate(next); err != nil {
		return file, err
	}
	file.Path, file.revision = cfg.profilePath, cfg.revision
	if !file.Sources.deferred() {
		file.normalize(next)
	}
	if err = file.writeProfile(file.Path, data); err != nil {
		return file, err
	}
	cfg.fingerprints, cfg.tunnelPins, cfg.revision = next.fingerprints, next.tunnelPins, file.revision
	return file, nil
}

func (f *ProfileFile) prepareReplacement(tmp *os.File, path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("请选择普通配置文件")
	}
	if info.Mode().Perm()&0222 == 0 {
		return errors.New("配置文件为只读")
	}
	original, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if sha256.Sum256(original) != f.revision {
		return errors.New("配置文件已修改，请重新打开后再保存")
	}
	return preserveProfileOwner(tmp, info)
}

// Serialize the final revision check and replacement for profile and SPA
// writers in this process. Other processes do not participate.
var profileWriteMu sync.Mutex

func (f *ProfileFile) writeProfile(path string, data []byte) error {
	profileWriteMu.Lock()
	defer profileWriteMu.Unlock()

	tmp, err := os.CreateTemp(filepath.Dir(path), ".uneasyconnect-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(data)
	if err == nil && path == f.Path {
		err = f.prepareReplacement(tmp, path)
	}
	closeErr := tmp.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if path != f.Path {
		if err = os.Link(tmp.Name(), path); errors.Is(err, os.ErrExist) {
			return errors.New("文件已存在，请先打开配置或更换文件名")
		}
	} else {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		return err
	}
	f.Path = path
	f.revision = sha256.Sum256(data)
	return nil
}

// ResolvePaths keeps relative certificate references usable when importing a profile.
func (f *ProfileFile) ResolvePaths() {
	resolve := func(path *string) {
		if *path != "" && !filepath.IsAbs(*path) {
			*path = filepath.Join(filepath.Dir(f.Path), *path)
		}
	}
	for k, src := range f.Sources {
		if src.File != "" {
			resolve(&src.File)
			f.Sources[k] = src
		}
	}
	s := &f.Connection.SSH
	for _, p := range []*string{&s.ConfigFile, &s.IdentityFile, &s.KnownHostsFile} {
		if !strings.HasPrefix(*p, "~/") {
			resolve(p)
		}
	}
	resolve(&f.Connection.TLS.CA)
	if t := f.VPN.Topsec; t != nil {
		resolve(&t.Certificate.Cert)
		resolve(&t.Certificate.Key)
	}
	if ec := f.VPN.EasyConnect; ec != nil {
		resolve(&ec.Certificate.Cert)
		resolve(&ec.Certificate.Key)
	}
}
