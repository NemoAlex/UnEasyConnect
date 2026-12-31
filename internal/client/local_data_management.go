package client

import (
	"errors"
	"os"
	"path/filepath"
	"time"

	"uneasyconnect/internal/atrustref/client/atrust/auth"
)

// LocalDataKind identifies one reset action. Resetting the generated aTrust
// identity also invalidates its cookies and SPA credential.
type LocalDataKind int

const (
	LocalATrustID LocalDataKind = iota + 1
	LocalTopsecID
	LocalSPA
	LocalCookies
	LocalAll
)

// LocalDataInfo is safe to pass to the settings UI. Cookie values, SPA
// credentials and account bindings never cross that boundary.
type LocalDataInfo struct {
	Path                           string
	ATrustDeviceID, TopsecDeviceID string
	HasSPA                         bool
	SPAUpdated                     time.Time
	Cookies                        []CookieInfo
}

type CookieInfo struct {
	Name, Domain, Path           string
	Expires                      time.Time
	Persistent, Secure, HTTPOnly bool
}

func (m *Manager) LocalData(profile string) (LocalDataInfo, error) {
	var info LocalDataInfo
	path, err := localDataPath(profile)
	if err != nil {
		return info, err
	}
	info.Path = path
	abs, err := filepath.Abs(profile)
	if err != nil {
		return info, err
	}
	d, err := loadLocalData(abs, false)
	if err != nil {
		return info, err
	}
	info.ATrustDeviceID, info.TopsecDeviceID = d.ATrustDeviceID, d.TopsecDeviceID
	info.HasSPA = len(d.SPA) > 0
	if info.HasSPA {
		info.SPAUpdated = time.Unix(d.SPAUpdated, 0)
	}
	var entries []auth.StoredCookie
	if d.Cookies != nil {
		entries = d.Cookies.Entries
	}
	m.mu.Lock()
	for scope, cookies := range m.aTrustCookies {
		if scope.profile == abs {
			entries = append(entries, cookies...)
		}
	}
	m.mu.Unlock()
	auth.SortStoredCookies(entries)
	for _, c := range entries {
		if auth.IsSessionAuthCookie(c.Name) {
			continue
		}
		info.Cookies = append(info.Cookies, CookieInfo{
			Name: c.Name, Domain: c.Domain, Path: c.Path, Expires: c.Expires,
			Persistent: c.Persistent, Secure: c.Secure, HTTPOnly: c.HttpOnly,
		})
	}
	return info, nil
}

func (m *Manager) ClearLocalData(profile string, kind LocalDataKind) error {
	path, err := localDataPath(profile)
	if err != nil {
		return err
	}
	abs, err := filepath.Abs(profile)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	file, _ := os.Stat(abs)
	for name, s := range m.sessions {
		current, _ := filepath.Abs(name)
		if current == abs || os.SameFile(file, s.file) {
			return errors.New("请先断开此配置的连接")
		}
	}
	lock, err := lockLocalData(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer lock.Close()
	// Full removal must also work when the JSON or a legacy file is damaged.
	var d localData
	if kind != LocalAll {
		d, err = readLocalJSON(path)
		if err != nil {
			return err
		}
	}
	var suffixes []string
	switch kind {
	case LocalATrustID:
		d.ATrustDeviceID = ""
		d.setSPA(nil)
		d.Cookies = nil
		suffixes = []string{legacyATrustID, legacySPA}
	case LocalTopsecID:
		d.TopsecDeviceID = ""
		suffixes = []string{legacyTopsecID}
	case LocalSPA:
		d.setSPA(nil)
		suffixes = []string{legacySPA}
	case LocalCookies:
		d.Cookies = nil
	case LocalAll:
		suffixes = legacySuffixes
	default:
		return errors.New("未知的本地数据类型")
	}
	for _, suffix := range suffixes {
		if err = removeLocalFile(abs + suffix); err != nil {
			return err
		}
	}
	if err = writeLocalJSON(path, d); err != nil {
		return err
	}
	if kind == LocalATrustID || kind == LocalCookies || kind == LocalAll {
		for scope := range m.aTrustCookies {
			if scope.profile == abs {
				delete(m.aTrustCookies, scope)
			}
		}
	}
	return nil
}
