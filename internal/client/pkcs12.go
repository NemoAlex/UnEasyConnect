package client

import (
	"crypto"
	"crypto/tls"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"software.sslmate.com/src/go-pkcs12"
	"uneasyconnect/internal/easyconnect"
)

func (cfg *Config) isPKCS12() bool {
	ext := strings.ToLower(filepath.Ext(cfg.ClientCert))
	return (cfg.Protocol == "easyconnect" || cfg.Protocol == "topsec") && (ext == ".p12" || ext == ".pfx")
}

func loadPKCS12(path string, opts *easyconnect.Options) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	const maxSize = 8 << 20
	data, err := io.ReadAll(io.LimitReader(f, maxSize+1))
	if err != nil {
		return err
	}
	if len(data) == 0 || len(data) > maxSize {
		return errors.New("P12/PFX 文件为空或超过 8 MiB")
	}
	// Allow unprotected files. An encrypted bundle is unlocked only at the
	// certificate step, never by a profile save, probe or password-only login.
	pair, err := decodePKCS12(data, "")
	if errors.Is(err, pkcs12.ErrIncorrectPassword) || errors.Is(err, pkcs12.ErrDecryption) {
		opts.UnlockCert = func(password string) (*tls.Certificate, error) {
			pair, err := decodePKCS12(data, password)
			if err != nil {
				return nil, errors.New("无法解锁 P12/PFX 证书，请检查密码、证书有效期和私钥")
			}
			return pair, nil
		}
		return nil
	}
	if err != nil {
		return errors.New("无法读取 P12/PFX 文件，请检查格式、证书有效期和私钥")
	}
	opts.Certificate = pair
	return nil
}

func decodePKCS12(data []byte, password string) (*tls.Certificate, error) {
	key, leaf, chain, err := pkcs12.DecodeChain(data, password)
	if err != nil {
		return nil, err
	}
	signer, ok := key.(crypto.Signer)
	pub, comparable := leaf.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !comparable || !pub.Equal(signer.Public()) {
		return nil, errors.New("P12/PFX 私钥与证书不匹配")
	}
	pair := &tls.Certificate{PrivateKey: key, Leaf: leaf, Certificate: [][]byte{leaf.Raw}}
	for _, ca := range chain {
		pair.Certificate = append(pair.Certificate, ca.Raw)
	}
	if err := checkCertificateDates(pair, time.Now()); err != nil {
		return nil, err
	}
	return pair, nil
}
