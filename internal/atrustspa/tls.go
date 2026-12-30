// Adapted from Voemp/nelan at a5268e8d07d4d192ea4e4b5b549fa407498089f3 (AGPL-3.0).
// Changes: explicit UDP destination and UnEasyConnect transport and trust policy.
package atrustspa

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"strings"

	utls "github.com/refraction-networking/utls"
)

// Conn allows cancellation to interrupt the underlying socket even when TLS is blocked.
type Conn interface {
	net.Conn
	NetConn() net.Conn
}

// HTTP's custom TLS dialer does not populate Response.TLS for uTLS sockets.
// Preserve the verified peer for the portal's additional identity checks.
func State(conn net.Conn) *tls.ConnectionState {
	if c, ok := conn.(*utls.UConn); ok {
		st := standardState(c.ConnectionState())
		return &st
	}
	return nil
}
func standardState(st utls.ConnectionState) tls.ConnectionState {
	return tls.ConnectionState{ServerName: st.ServerName, PeerCertificates: st.PeerCertificates, VerifiedChains: st.VerifiedChains, Version: st.Version, CipherSuite: st.CipherSuite, HandshakeComplete: st.HandshakeComplete}
}

// ConfigureHTTP installs the SPA handshake only for the configured portal.
// Do not forward the SPA extension to external login sites.
func ConfigureHTTP(tr *http.Transport, gateway string) {
	tr.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		if !strings.EqualFold(host, gateway) {
			return nil, errors.New("SPA 不允许跨 VPN 服务器连接")
		}
		if tr.DialContext == nil {
			return nil, errors.New("SPA 未配置 VPN 服务器拨号器")
		}
		raw, err := tr.DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		cfg := tr.TLSClientConfig.Clone()
		cfg.ServerName = host
		conn, err := Handshake(ctx, raw, cfg)
		if err != nil {
			raw.Close()
		}
		return conn, err
	}
}

func Handshake(ctx context.Context, raw net.Conn, cfg *tls.Config) (Conn, error) {
	spa, ok := raw.(*spaConn)
	if !ok {
		conn := tls.Client(raw, cfg)
		if err := conn.HandshakeContext(ctx); err != nil {
			return nil, err
		}
		return conn, nil
	}
	data, err := spaTLSClientHelloExtensionData(spa.seed)
	if err != nil {
		return nil, err
	}
	uc := &utls.Config{ServerName: cfg.ServerName, RootCAs: cfg.RootCAs, InsecureSkipVerify: cfg.InsecureSkipVerify, SessionTicketsDisabled: true, KeyLogWriter: cfg.KeyLogWriter, VerifyPeerCertificate: cfg.VerifyPeerCertificate}
	if verify := cfg.VerifyConnection; verify != nil {
		uc.VerifyConnection = func(st utls.ConnectionState) error {
			return verify(standardState(st))
		}
	}
	for _, cert := range cfg.Certificates {
		uc.Certificates = append(uc.Certificates, utls.Certificate{Certificate: cert.Certificate, PrivateKey: cert.PrivateKey, Leaf: cert.Leaf})
	}
	conn := utls.UClient(spa.Conn, uc, utls.HelloCustom)
	spec := utls.ClientHelloSpec{
		TLSVersMin: tls.VersionTLS12, TLSVersMax: tls.VersionTLS13,
		CipherSuites: []uint16{
			tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384, tls.TLS_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		},
		CompressionMethods: []byte{0},
		Extensions: []utls.TLSExtension{
			&utls.SNIExtension{},
			&utls.ExtendedMasterSecretExtension{},
			&utls.RenegotiationInfoExtension{},
			&utls.SupportedCurvesExtension{Curves: []utls.CurveID{utls.X25519, utls.CurveP256, utls.CurveP384}},
			&utls.SupportedPointsExtension{SupportedPoints: []byte{0}},
			&utls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []utls.SignatureScheme{
				utls.PSSWithSHA256, utls.ECDSAWithP256AndSHA256, utls.Ed25519, utls.PSSWithSHA384, utls.PSSWithSHA512,
				utls.PKCS1WithSHA256, utls.PKCS1WithSHA384, utls.PKCS1WithSHA512,
				utls.ECDSAWithP384AndSHA384, utls.ECDSAWithP521AndSHA512,
			}},
			&utls.SupportedVersionsExtension{Versions: []uint16{tls.VersionTLS13, tls.VersionTLS12}},
			&utls.KeyShareExtension{KeyShares: []utls.KeyShare{{Group: utls.X25519}}},
			&utls.GenericExtension{Id: spaTLSExtensionType, Data: data},
		},
	}
	if err := conn.ApplyPreset(&spec); err != nil {
		return nil, err
	}
	if err := conn.HandshakeContext(ctx); err != nil {
		var cert *utls.CertificateVerificationError
		if errors.As(err, &cert) {
			return nil, &tls.CertificateVerificationError{UnverifiedCertificates: cert.UnverifiedCertificates, Err: cert.Err}
		}
		return nil, err
	}
	return conn, nil
}
