package client

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"time"

	"uneasyconnect/internal/easyconnect"
)

// Check files only when they are used. Keep the original bundle for TopSAP TLCP.
func (cfg *Config) loadTLSFiles(opts *easyconnect.Options) ([]byte, error) {
	now := time.Now()
	var ca []byte
	if !cfg.Insecure && len(cfg.fingerprints) == 0 && cfg.CA != "" {
		data, err := os.ReadFile(cfg.CA)
		if err != nil {
			return nil, err
		}
		pool, err := x509.SystemCertPool()
		if err != nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(data) {
			return nil, errors.New("connection.tls.ca 中没有有效的 PEM 证书")
		}
		// Bundles may contain expired roots alongside current replacements.
		current := false
		for rest := data; len(rest) > 0; {
			block, tail := pem.Decode(rest)
			if block == nil {
				break
			}
			rest = tail
			if block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
				continue
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if err == nil && !now.Before(cert.NotBefore) && !now.After(cert.NotAfter) {
				current = true
				break
			}
		}
		if !current {
			return nil, errors.New("connection.tls.ca 中的证书均已过期或尚未生效")
		}
		ca = data
		opts.RootCAs = pool
	}
	if cfg.isPKCS12() {
		return ca, loadPKCS12(cfg.ClientCert, opts)
	}
	if cfg.ClientCert != "" {
		pair, err := tls.LoadX509KeyPair(cfg.ClientCert, cfg.ClientKey)
		if err != nil {
			return nil, fmt.Errorf("请检查 客户端证书、私钥文件及其匹配关系：%w", err)
		}
		if err := checkCertificateDates(&pair, now); err != nil {
			return nil, err
		}
		opts.Certificate = &pair
	}
	return ca, nil
}

func checkCertificateDates(pair *tls.Certificate, now time.Time) error {
	for _, der := range pair.Certificate {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return errors.New("无法解析 客户端证书链")
		}
		if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
			return fmt.Errorf("客户端证书链中有证书不在有效期内（%s 至 %s）", cert.NotBefore.Format(time.RFC3339), cert.NotAfter.Format(time.RFC3339))
		}
	}

	return nil
}
