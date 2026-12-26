package atrust

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"uneasyconnect/internal/atrustspa"

	"uneasyconnect/internal/atrustref/client"
)

// NodeTLSError identifies the handshake which supplied the untrusted leaf.
type NodeTLSError struct {
	Address string
	Err     error
}

func (e *NodeTLSError) Error() string { return "aTrust node " + e.Address + ": " + e.Err.Error() }
func (e *NodeTLSError) Unwrap() error { return e.Err }

// NodeTLSErrors returns each failed node handshake in a wrapped or joined error.
// Different targets behind one advertised address can present different leaves.
func NodeTLSErrors(err error) []*NodeTLSError {
	var nodes []*NodeTLSError
	var visit func(error)
	visit = func(err error) {
		switch e := err.(type) {
		case *NodeTLSError:
			nodes = append(nodes, e)
		case interface{ Unwrap() []error }:
			for _, child := range e.Unwrap() {
				visit(child)
			}
		case interface{ Unwrap() error }:
			visit(e.Unwrap())
		}
	}
	visit(err)
	return nodes
}

func nodeTLSConfig(dialer client.UnderlayDialer, address string, fallback *tls.Config) *tls.Config {
	if provider, ok := dialer.(interface{ TunnelTLSConfig(string) *tls.Config }); ok {
		return provider.TunnelTLSConfig(address).Clone()
	}
	if provider, ok := dialer.(interface{ TLSConfig() *tls.Config }); ok {
		return provider.TLSConfig().Clone()
	}
	if fallback == nil {
		return &tls.Config{}
	}
	return fallback.Clone()
}

func (c *Client) lineTLSConfig(line nodeLine) *tls.Config {
	config := nodeTLSConfig(c.underlayDialer, line.address, c.TLSConfig)
	config.ServerName, _, _ = net.SplitHostPort(line.address)
	config.SessionTicketsDisabled = true
	if c.tlsKeyLogWriter != nil {
		config.KeyLogWriter = c.tlsKeyLogWriter
	}
	return config
}

func (c *Client) nodeDialer(line nodeLine) client.DialContextFunc {
	if d, ok := c.underlayDialer.(interface {
		DialNodeContext(context.Context, string, string, string) (net.Conn, error)
	}); ok {
		return func(ctx context.Context, network, target string) (net.Conn, error) {
			return d.DialNodeContext(ctx, network, line.address, target)
		}
	}
	return c.underlayDialer.DialContext
}

func (c *Client) dialNode(ctx context.Context, line nodeLine) (atrustspa.Conn, error) {
	if c.underlayDialer == nil {
		return nil, errors.New("underlay dialer is required")
	}
	rawConn, err := c.nodeDialer(line)(ctx, "tcp", line.target)
	if err != nil {
		return nil, lineFailure(err)
	}
	cfg := c.lineTLSConfig(line)
	if verify := cfg.VerifyConnection; verify != nil {
		cfg.VerifyConnection = func(state tls.ConnectionState) error {
			if err := verify(state); err != nil {
				return &NodeTLSError{Address: line.address, Err: err}
			}
			return nil
		}
	}
	tlsConn, err := atrustspa.Handshake(ctx, rawConn, cfg)
	if err != nil {
		_ = rawConn.Close()
		var verification *tls.CertificateVerificationError
		if errors.As(err, &verification) {
			err = &NodeTLSError{Address: line.address, Err: err}
		}
		return nil, lineFailure(err)
	}
	return tlsConn, nil
}
