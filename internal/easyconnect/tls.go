package easyconnect

import (
	"crypto/x509"
	"errors"
	"time"

	utls "github.com/refraction-networking/utls"
)

// Retain only intermediates, never the leaf or trust anchor. Replace rather
// than accumulate chains so the cache stays bounded and follows HTTPS renewal.
// The cache belongs to this gateway client and is never persisted or shared.
func (c *Client) rememberHTTPSIntermediates(chains [][]*x509.Certificate) {
	if len(chains) == 0 {
		return
	}
	var pool *x509.CertPool
	for _, chain := range chains {
		for i := 1; i+1 < len(chain); i++ {
			if chain[i].IsCA {
				if pool == nil {
					pool = x509.NewCertPool()
				}
				pool.AddCert(chain[i])
			}
		}
	}
	c.intermediatesMu.Lock()
	c.intermediates = pool
	c.intermediatesMu.Unlock()
}

func (c *Client) tokenTLSConfig() *utls.Config {
	cfg := &utls.Config{ServerName: c.tls.ServerName, RootCAs: c.tls.RootCAs, InsecureSkipVerify: c.tls.InsecureSkipVerify}
	if len(c.fingerprints) > 0 {
		cfg.VerifyConnection = func(state utls.ConnectionState) error { return c.fingerprints.VerifyLeaf(state.PeerCertificates) }
	}
	return cfg
}

func (c *Client) tunnelTLSConfig() *utls.Config {
	cfg := c.tokenTLSConfig()
	if cfg.InsecureSkipVerify {
		return cfg
	}
	c.intermediatesMu.RLock()
	var intermediates *x509.CertPool
	if c.intermediates != nil {
		intermediates = c.intermediates.Clone()
	}
	c.intermediatesMu.RUnlock()
	if intermediates == nil {
		return cfg
	}
	// uTLS cannot supplement the intermediate pool of its built-in verifier.
	// Replace it with mandatory x509 verification, retaining the original roots,
	// hostname, current validity and server-auth usage checks. Cached certificates
	// are chain-building candidates only; they never become trust anchors.
	cfg.InsecureSkipVerify = true
	cfg.VerifyConnection = func(state utls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 {
			return errors.New("L3IP peer did not provide a certificate")
		}
		pool := intermediates.Clone()
		for _, cert := range state.PeerCertificates[1:] {
			pool.AddCert(cert)
		}
		_, err := state.PeerCertificates[0].Verify(x509.VerifyOptions{
			Roots: cfg.RootCAs, Intermediates: pool, DNSName: cfg.ServerName,
			CurrentTime: time.Now(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		})
		if err != nil {
			return &utls.CertificateVerificationError{UnverifiedCertificates: state.PeerCertificates, Err: err}
		}
		return nil
	}
	return cfg
}
