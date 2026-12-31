package client

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"strings"

	"golang.org/x/crypto/scrypt"
	"uneasyconnect/internal/atrust"
	"uneasyconnect/internal/atrustspa"
)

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
	d, err := loadLocalData(profile, true)
	if err != nil {
		return "", err
	}
	return d.ATrustDeviceID, nil
}

func (c *Config) enableSPA(ac *atrust.Client, profile, device string, probe bool) error {
	if atrustspa.ActivationID(c.spaCode) == "" || profile == "" || device == "" || c.Insecure && len(c.fingerprints) == 0 {
		return ac.EnableSPA(c.spaAddress, c.spaCode)
	}
	seed, save, err := openSPAStore(profile, device, c.spaAddress, c.spaCode, probe)
	if err != nil {
		return &stopReconnectError{err}
	}
	return ac.EnableSPAWithStore(c.spaAddress, c.spaCode, seed, save)
}

// The activation itself is never persisted here.
// A new code, gateway or device selects a new credential only after issuance.
func openSPAStore(profile, device, gateway, code string, probe bool) (string, func(string) error, error) {
	d, err := loadLocalData(profile, probe)
	old := d.SPA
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
				return "", nil, errors.New("SPA 换发凭据校验失败，请检查此配置的本地存储数据")
			}
			defer clear(plain)
			return string(plain), nil, nil
		}
	}
	if probe {
		return "", nil, nil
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
		data := append(header, sealed...)
		if !validSPAStore(data) {
			return errors.New("SPA 换发凭据格式无效")
		}
		_, err = updateLocalData(profile, func(d *localData) error {
			if !bytes.Equal(d.SPA, old) {
				return errors.New("SPA 换发凭据已变更")
			}
			d.setSPA(data)
			return nil
		})
		return err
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

func validSPAStore(data []byte) bool {
	return len(data) >= len(spaStoreVersion)+32+28 && len(data) <= 512 && bytes.HasPrefix(data, []byte(spaStoreVersion))
}
