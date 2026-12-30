//go:build !windows

package client

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

func protectATrustCookies(plain, binding []byte) ([]byte, error) {
	aead, err := aTrustCookieCipher(true)
	if err != nil {
		return nil, err
	}
	return aead.Seal(nil, nil, plain, binding), nil
}

func unprotectATrustCookies(sealed, binding []byte) ([]byte, error) {
	aead, err := aTrustCookieCipher(false)
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, nil, sealed, binding)
}

// The cache key is local to the OS user, independent of VPN credentials and
// never stored in the profile. Losing it invalidates the cache.
func aTrustCookieCipher(create bool) (cipher.AEAD, error) {
	root, err := os.UserCacheDir()
	if err != nil || !filepath.IsAbs(root) {
		return nil, errors.New("无法确定 aTrust 密钥目录")
	}
	dir := filepath.Join(root, "UnEasyConnect", "keys")
	if create {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return nil, err
		}
	}
	private := func(info os.FileInfo) bool {
		stat, ok := info.Sys().(*syscall.Stat_t)
		return ok && int(stat.Uid) == os.Geteuid() && info.Mode().Perm()&0077 == 0
	}
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() || !private(info) {
		return nil, errors.New("aTrust 密钥目录不可用或权限不安全")
	}
	path := filepath.Join(dir, "atrust-cookies.key")
	var key [32]byte
	defer clear(key[:])
	info, err := os.Lstat(path)
	if create && errors.Is(err, os.ErrNotExist) {
		if err := createATrustCookieKey(dir, path); err != nil {
			return nil, err
		}
		info, err = os.Lstat(path)
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() != int64(len(key)) || !private(info) {
		return nil, errors.New("aTrust 密钥不可用或权限不安全")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if opened, err := f.Stat(); err != nil || !os.SameFile(info, opened) || !private(opened) {
		return nil, errors.New("aTrust 密钥已变更")
	}
	if _, err := io.ReadFull(f, key[:]); err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func createATrustCookieKey(dir, path string) error {
	var key [32]byte
	defer clear(key[:])
	tmp, err := os.CreateTemp(dir, ".uneasyconnect-cookies-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = rand.Read(key[:]); err == nil {
		_, err = tmp.Write(key[:])
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	// A second process may publish first. Never overwrite its key.
	if err = os.Link(tmp.Name(), path); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return nil
}
