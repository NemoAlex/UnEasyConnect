package topsec

import (
	"context"
	"errors"
	"net"
	"time"

	"gitee.com/Trisia/gotlcp/tlcp"
	"github.com/emmansun/gmsm/smx509"

	"uneasyconnect/internal/protocol"
)

// TLCPConfig uses the SM-aware certificate parser. A crypto/x509.CertPool
// cannot represent these roots reliably; callers must supply the original PEM.
// This configuration is separate from the ordinary HTTPS portal configuration.
func TLCPConfig(caPEM []byte, insecure bool) (*tlcp.Config, error) {
	roots, err := smx509.SystemCertPool()
	if err != nil {
		roots = smx509.NewCertPool()
	}
	if len(caPEM) > 0 && !roots.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("no valid national-crypto CA certificate")
	}
	return &tlcp.Config{RootCAs: roots, InsecureSkipVerify: insecure, MinVersion: tlcp.VersionTLCP, MaxVersion: tlcp.VersionTLCP, CipherSuites: []uint16{tlcp.ECC_SM4_CBC_SM3}}, nil
}

// DialTLCP performs a handshake only. It preserves the selected direct/SOCKS
// dialer, verifies certificates by default, and never retries using ordinary TLS.
// Authentication, HTTP and exchange frames are separate layers.
func DialTLCP(ctx context.Context, d protocol.Dialer, address string, timeout time.Duration, config *tlcp.Config) (*tlcp.Conn, error) {
	if d == nil || config == nil || timeout <= 0 {
		return nil, errors.New("TLCP dialer, config and positive timeout required")
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	cfg := config.Clone()
	if cfg.ServerName == "" {
		cfg.ServerName = host
	}
	handshakeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	raw, err := d.DialContext(handshakeCtx, "tcp", address)
	if err != nil {
		return nil, err
	}
	deadline, _ := handshakeCtx.Deadline()
	if err = raw.SetDeadline(deadline); err != nil {
		raw.Close()
		return nil, err
	}
	// Closing on cancellation also interrupts peers that stall mid-handshake.
	stop := context.AfterFunc(handshakeCtx, func() { raw.Close() })
	conn := tlcp.Client(raw, cfg)
	err = conn.HandshakeContext(handshakeCtx)
	stopped := stop()
	if err == nil && !stopped {
		err = handshakeCtx.Err()
	}
	if err == nil {
		err = handshakeCtx.Err()
	}
	if err != nil {
		raw.Close()
		return nil, err
	}
	if err = raw.SetDeadline(time.Time{}); err != nil {
		raw.Close()
		return nil, err
	}
	return conn, nil
}

func (c *Client) gatewayTLCPConfig(caPEM []byte) (*tlcp.Config, error) {
	cfg, err := TLCPConfig(caPEM, c.opts.Insecure)
	pins := c.opts.Fingerprints
	if err != nil || len(pins) == 0 {
		return cfg, err
	}
	cfg.InsecureSkipVerify = true
	cfg.VerifyConnection = func(state tlcp.ConnectionState) error {
		// TLCP presents signing and encryption leaves before the chain.
		if len(state.PeerCertificates) < 2 {
			return errors.New("国密 VPN 服务器缺少签名或加密证书")
		}
		var missing []protocol.GatewayCertificate
		for i, role := range []string{"签名证书", "加密证书"} {
			cert := state.PeerCertificates[i]
			if !pins.Matches(cert.Raw) {
				missing = append(missing, protocol.NewGatewayCertificate(role, cert.Raw, cert.NotBefore, cert.NotAfter))
			}
		}
		if len(missing) > 0 {
			return &protocol.FingerprintMismatch{Certificates: missing}
		}
		return nil
	}
	return cfg, nil
}
