package client

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"
)

const (
	legacyATrustID   = ".atrust-device-id"
	legacyTopsecID   = ".topsec-device-id"
	legacySPA        = ".atrust-spa"
	localDataVersion = 1
	maxLocalDataSize = maxATrustCookieFileSize + 4096
)

type localData struct {
	Version        int         `json:"version"`
	ATrustDeviceID string      `json:"atrust_device_id,omitempty"`
	TopsecDeviceID string      `json:"topsec_device_id,omitempty"`
	SPA            []byte      `json:"atrust_spa,omitempty"` // The original sealed credential, never the activation code.
	SPAUpdated     int64       `json:"spa_updated_at,omitempty"`
	Cookies        *cookieData `json:"atrust_cookies,omitempty"`
}

func (d localData) empty() bool {
	return d.ATrustDeviceID == "" && d.TopsecDeviceID == "" && len(d.SPA) == 0 && d.Cookies == nil
}

func localDataPath(profile string) (string, error) {
	if profile == "" {
		return "", errors.New("配置路径为空")
	}
	abs, err := filepath.Abs(profile)
	if err != nil {
		return "", err
	}
	dir, err := localDataDir()
	if err != nil {
		return "", err
	}
	if !filepath.IsAbs(dir) {
		return "", errors.New("无法确定用户数据目录")
	}
	sum := sha256.Sum256([]byte(abs))
	return filepath.Join(dir, hex.EncodeToString(sum[:])+".json"), nil
}

// A missing file is distinct from an empty or damaged one. Never overwrite
// malformed user data with a new identity or follow a sidecar symlink.
func readLocalFile(path string, limit int64) ([]byte, os.FileInfo, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, nil, fmt.Errorf("本地数据文件类型或大小无效：%s", filepath.Base(path))
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return nil, nil, errors.New("本地数据文件已变更")
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, nil, err
	}
	if int64(len(b)) > limit {
		return nil, nil, errors.New("本地数据文件过大")
	}
	return b, opened, nil
}

func readLocalJSON(path string) (localData, error) {
	d := localData{Version: localDataVersion}
	dir, err := os.Lstat(filepath.Dir(path))
	if errors.Is(err, os.ErrNotExist) {
		return d, nil
	}
	if err != nil {
		return d, err
	}
	if !dir.IsDir() {
		return d, errors.New("本地数据目录不可用")
	}
	b, info, err := readLocalFile(path, maxLocalDataSize)
	if err != nil || info == nil {
		return d, err
	}
	d.Version = 0
	if json.Unmarshal(b, &d) != nil || d.Version != localDataVersion {
		return localData{}, errors.New("本地数据文件格式或版本无效")
	}
	for _, id := range []string{d.ATrustDeviceID, d.TopsecDeviceID} {
		if id != "" {
			if _, err := validateDeviceID(id); err != nil {
				return localData{}, err
			}
		}
	}
	if d.SPA != nil && !validSPAStore(d.SPA) {
		return localData{}, errors.New("SPA 换发凭据格式无效")
	}
	return d, nil
}

func removeLocalFile(path string) error {
	st, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("本地数据不是普通文件：%s", filepath.Base(path))
	}
	return os.Remove(path)
}

func writeLocalJSON(path string, d localData) error {
	if d.empty() {
		return removeLocalFile(path)
	}
	buf, err := json.Marshal(d)
	if err != nil {
		return err
	}
	if len(buf) > maxLocalDataSize {
		return errors.New("本地数据超出大小限制")
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".data-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err = ownLocalFile(tmp); err == nil {
		_, err = tmp.Write(buf)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

var legacySuffixes = []string{legacyATrustID, legacyTopsecID, legacySPA}

type legacyFile struct {
	path string
	data []byte
}

// Do not import the unreleased cookie cache. Only retire sidecars that
// actually match the committed data, including after an interrupted move.
func (d *localData) importLegacy(profile string) ([]legacyFile, error) {
	var migrated []legacyFile
	for _, suffix := range legacySuffixes {
		path := profile + suffix
		b, info, err := readLocalFile(path, 512)
		if err != nil {
			return nil, err
		}
		if info == nil {
			continue
		}
		switch suffix {
		case legacySPA:
			if !validSPAStore(b) {
				return nil, errors.New("旧 SPA 换发凭据格式无效")
			}
			if d.SPA == nil {
				d.SPA, d.SPAUpdated = b, info.ModTime().Unix()
			}
			if !bytes.Equal(d.SPA, b) {
				continue
			}
		default:
			id, err := validateDeviceID(strings.TrimSpace(string(b)))
			if err != nil {
				return nil, err
			}
			dst := &d.ATrustDeviceID
			if suffix == legacyTopsecID {
				dst = &d.TopsecDeviceID
			}
			if *dst == "" {
				*dst = id
			}
			if *dst != id {
				continue
			}
		}
		migrated = append(migrated, legacyFile{path, b})
	}
	return migrated, nil
}

// Serialize the complete read/modify/replace operation across both front
// ends. Edits replace fields and never mutate slices in the original snapshot.
func updateLocalData(profile string, edit func(*localData) error) (localData, error) {
	path, err := localDataPath(profile)
	if err != nil {
		return localData{}, err
	}
	lock, err := lockLocalData(filepath.Dir(path))
	if err != nil {
		return localData{}, err
	}
	defer lock.Close()
	before, err := readLocalJSON(path)
	if err != nil {
		return localData{}, err
	}
	d := before
	migrated, err := d.importLegacy(profile)
	if err != nil {
		return localData{}, err
	}
	if edit != nil {
		if err = edit(&d); err != nil {
			return localData{}, err
		}
	}
	if !reflect.DeepEqual(before, d) {
		if err = writeLocalJSON(path, d); err != nil {
			return localData{}, err
		}
	}
	if len(migrated) > 0 {
		check, err := readLocalJSON(path)
		if err != nil {
			return localData{}, err
		}
		if !reflect.DeepEqual(check, d) {
			return localData{}, errors.New("本地数据迁移校验失败，已保留旧文件")
		}
		for _, old := range migrated {
			// A still-running older client does not participate in our lock.
			current, st, err := readLocalFile(old.path, 512)
			if err != nil {
				return d, err
			}
			if st == nil {
				continue
			}
			if !bytes.Equal(current, old.data) {
				return d, errors.New("迁移期间旧文件已变更，已保留旧文件")
			}
			if err := removeLocalFile(old.path); err != nil {
				return d, err
			}
		}
	}
	return d, nil
}

func hasLegacyData(profile string) bool {
	if profile == "" {
		return false
	}
	for _, suffix := range legacySuffixes {
		if _, err := os.Lstat(profile + suffix); !errors.Is(err, os.ErrNotExist) {
			return true
		}
	}
	return false
}

// MigrateLocalData moves the old generated IDs and sealed SPA credential
// without opening the YAML or evaluating any of its configured sources.
func MigrateLocalData(profile string) error {
	if !hasLegacyData(profile) {
		return nil
	}
	_, err := updateLocalData(profile, nil)
	return err
}

// Browsing an empty profile must not create a file. Probes can read the old
// values but must never move files, issue an identity or save credentials.
func loadLocalData(profile string, probe bool) (localData, error) {
	path, err := localDataPath(profile)
	if err != nil {
		return localData{}, err
	}
	if !probe && hasLegacyData(profile) {
		return updateLocalData(profile, nil)
	}
	d, err := readLocalJSON(path)
	if err == nil && probe {
		_, err = d.importLegacy(profile)
	}
	return d, err
}

func (d *localData) setSPA(data []byte) {
	d.SPA = data
	d.SPAUpdated = 0
	if len(data) > 0 {
		d.SPAUpdated = time.Now().Unix()
	}
}
