package protocol

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Fingerprints is the per-profile allowlist of SHA-256 hashes of DER leaf certificates.
type Fingerprints map[[sha256.Size]byte]struct{}

func ParseFingerprints(value string) (Fingerprints, error) {
	if value == "" {
		return nil, nil
	}
	pins := make(Fingerprints)
	for i, part := range strings.Split(value, ",") {
		s := strings.TrimSpace(part)
		if label, rest, ok := strings.Cut(s, ":"); ok && strings.EqualFold(label, "SHA256") {
			s = strings.TrimSpace(rest)
		}
		if len(s) == sha256.Size*3-1 {
			pairs := strings.Split(s, ":")
			for _, pair := range pairs {
				if len(pair) != 2 {
					return nil, fmt.Errorf("connection.tls.fingerprint 第 %d 项的冒号分隔格式错误", i+1)
				}
			}
			s = strings.Join(pairs, "")
		}
		var hash [sha256.Size]byte
		if len(s) != hex.EncodedLen(sha256.Size) {
			return nil, fmt.Errorf("connection.tls.fingerprint 第 %d 项长度错误，应为 64 位十六进制字符", i+1)
		}
		if _, err := hex.Decode(hash[:], []byte(s)); err != nil {
			return nil, fmt.Errorf("connection.tls.fingerprint 第 %d 项应为 64 位十六进制 SHA-256 指纹", i+1)
		}
		pins[hash] = struct{}{}
	}
	return pins, nil
}

type GatewayCertificate struct {
	Role, SHA256        string
	NotBefore, NotAfter time.Time
}

func NewGatewayCertificate(role string, der []byte, start, end time.Time) GatewayCertificate {
	return GatewayCertificate{role, fmt.Sprintf("%X", sha256.Sum256(der)), start, end}
}

type FingerprintMismatch struct{ Certificates []GatewayCertificate }

func (e *FingerprintMismatch) Error() string {
	return fmt.Sprintf("VPN 服务器%s指纹不匹配，请通过可信渠道重新确认。收到的 SHA-256 为 %s", e.Certificates[0].Role, e.Certificates[0].SHA256)
}

func (p Fingerprints) Matches(der []byte) bool {
	_, ok := p[sha256.Sum256(der)]
	return ok && len(der) > 0
}

func (p Fingerprints) VerifyLeaf(certs []*x509.Certificate) error {
	if len(certs) == 0 {
		return errors.New("VPN 服务器未提供服务器证书，无法核对指纹")
	}
	leaf := certs[0]
	if !p.Matches(leaf.Raw) {
		return &FingerprintMismatch{[]GatewayCertificate{NewGatewayCertificate("证书", leaf.Raw, leaf.NotBefore, leaf.NotAfter)}}
	}
	return nil
}

// GatewayTLSConfig is shared by the three HTTPS clients and standard TLS tunnels.
func (o Options) GatewayTLSConfig() *tls.Config {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: o.RootCAs, InsecureSkipVerify: o.Insecure}
	if pins := o.Fingerprints; len(pins) > 0 {
		cfg.InsecureSkipVerify = true
		cfg.VerifyConnection = func(state tls.ConnectionState) error { return pins.VerifyLeaf(state.PeerCertificates) }
	}
	return cfg
}
