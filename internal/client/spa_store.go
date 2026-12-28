package client

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/scrypt"
	"uneasyconnect/internal/atrust"
	"uneasyconnect/internal/atrustspa"
)

const SPAStoreSuffix = ".atrust-spa"
const spaStoreVersion = "UEC-SPA1"

// Discovery must not create a new device. Reuse the original device for
// both the cached SPA credential and the device identifier in UDP packets.
func (c *Config) spaProbeDevice(profile string) (string, error) {
	if atrustspa.ActivationID(c.spaCode) == "" || profile == "" {
		return "", nil
	}
	if c.ATrustDeviceID != "" {
		return c.ATrustDeviceID, nil
	}
	b, err := os.ReadFile(profile + ".atrust-device-id")
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", errors.New("无法读取 SPA 设备 ID")
	}
	return validateDeviceID(strings.TrimSpace(string(b)))
}

func (c *Config) enableSPA(ac *atrust.Client, profile, device string, probe bool) error {
	if atrustspa.ActivationID(c.spaCode) == "" || profile == "" || device == "" || c.Insecure && len(c.fingerprints) == 0 {
		return ac.EnableSPA(c.spaAddress, c.spaCode)
	}
	seed, save, err := openSPAStore(profile, device, c.spaAddress, c.spaCode)
	if err != nil {
		return &stopReconnectError{err}
	}
	if probe {
		save = nil
	}
	return ac.EnableSPAWithStore(c.spaAddress, c.spaCode, seed, save)
}

// One sidecar per profile. The activation itself is never persisted here.
// A new code, gateway or device selects a new credential only after issuance.
func openSPAStore(profile, device, gateway, code string) (string, func(string) error, error) {
	path := profile + SPAStoreSuffix
	old, err := readSPAStore(path)
	if err != nil {
		return "", nil, err
	}
	scope := spaStoreVersion + "\x00" + strings.ToLower(gateway) + "\x00" + device
	if len(old) > 0 {
		aead, tag, err := spaStoreCipher(code, scope, old[len(spaStoreVersion):len(spaStoreVersion)+16])
		if err != nil {
			return "", nil, err
		}
		offset := len(spaStoreVersion) + 16
		if bytes.Equal(old[offset:offset+16], tag) {
			plain, err := aead.Open(nil, nil, old[offset+16:], old[:offset+16])
			if err != nil {
				return "", nil, errors.New("SPA 换发凭据校验失败，请检查配置旁的 .atrust-spa 文件")
			}
			defer clear(plain)
			return string(plain), nil, nil
		}
	}
	return "", func(seed string) error {
		var salt [16]byte
		if _, err := rand.Read(salt[:]); err != nil {
			return err
		}
		aead, tag, err := spaStoreCipher(code, scope, salt[:])
		if err != nil {
			return err
		}
		header := append([]byte(spaStoreVersion), salt[:]...)
		header = append(header, tag...)
		sealed := aead.Seal(nil, nil, []byte(seed), header)
		return writeSPAStore(profile, old, append(header, sealed...))
	}, nil
}

func spaStoreCipher(code, scope string, salt []byte) (cipher.AEAD, []byte, error) {
	key, err := scrypt.Key([]byte(code), append([]byte(scope), salt...), 32768, 8, 1, 48)
	if err != nil {
		return nil, nil, err
	}
	defer clear(key[:32])
	block, err := aes.NewCipher(key[:32])
	if err != nil {
		return nil, nil, err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	return aead, key[32:], err
}

func readSPAStore(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > 512 {
		return nil, errors.New("无法读取 SPA 换发凭据，请检查配置旁的 .atrust-spa 文件")
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) < len(spaStoreVersion)+32+28 || !bytes.HasPrefix(data, []byte(spaStoreVersion)) {
		return nil, errors.New("SPA 换发凭据文件格式无效")
	}
	return data, nil
}

func writeSPAStore(profile string, old, data []byte) error {
	lock, err := lockProfile(profile)
	if err != nil {
		return err
	}
	defer lock.Close()
	path := profile + SPAStoreSuffix
	current, err := readSPAStore(path)
	if err != nil || !bytes.Equal(current, old) {
		return errors.New("SPA 换发凭据已变更")
	}
	info, err := os.Stat(profile)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(profile), ".uneasyconnect-spa-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(data); err == nil {
		err = preserveProfileOwner(tmp, info)
	}
	if err == nil {
		err = tmp.Sync()
	}
	closeErr := tmp.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(tmp.Name(), path)
}
