package ping

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"strconv"
	"sync"
	"time"

	"uneasyconnect/internal/atrustref/client"
	"uneasyconnect/internal/atrustspa"
)

// TCPing measures TLS connection latency for one node.
type TCPing struct {
	TLSConfig *tls.Config
	// VerificationError is read only after the probe has finished.
	VerificationError error
	target            *Target
	done              chan struct{}
	result            *Result
	dial              client.DialContextFunc
	startOnce         sync.Once
}

// SetDialContext overrides the system dialer used by TCPing.
func (tcping *TCPing) SetDialContext(dial client.DialContextFunc) {
	tcping.dial = dial
}

func NewTCPing() *TCPing {
	return &TCPing{
		done: make(chan struct{}),
	}
}

func (tcping *TCPing) SetTarget(target *Target) {
	tcping.target = target
	if tcping.result == nil {
		tcping.result = &Result{Target: target}
	}
}

func (tcping *TCPing) Result() *Result {
	return tcping.result
}

// StartWithContext starts the probe loop with caller-owned cancellation.
func (tcping *TCPing) StartWithContext(ctx context.Context) <-chan struct{} {
	if ctx == nil {
		ctx = context.Background()
	}
	tcping.startOnce.Do(func() {
		go func() {
			defer close(tcping.done)
			tcping.run(ctx)
		}()
	})
	return tcping.done
}

func (tcping *TCPing) run(ctx context.Context) {
	if tcping.target == nil || tcping.result == nil {
		return
	}
	ticker := time.NewTicker(tcping.target.Interval)
	defer ticker.Stop()
	for {
		if tcping.target.Counter != 0 && tcping.result.Counter >= tcping.target.Counter {
			return
		}
		if tcping.result.Counter != 0 {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}

		duration, err := tcping.ping(ctx)
		if ctx.Err() != nil {
			return
		}
		tcping.result.Counter++
		if tcping.VerificationError != nil {
			return
		}
		if err != nil {
			continue
		}
		tcping.result.SuccessCounter++
		tcping.result.TotalDuration += duration
	}
}

func (tcping *TCPing) ping(parent context.Context) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(parent, tcping.target.Timeout)
	defer cancel()

	startedAt := time.Now()
	dial := (&net.Dialer{}).DialContext
	if tcping.dial != nil {
		dial = tcping.dial
	}
	conn, err := dial(ctx, "tcp", net.JoinHostPort(tcping.target.Host, strconv.Itoa(tcping.target.Port)))
	if err != nil {
		return 0, contextError(ctx, err)
	}
	defer conn.Close()

	cfg := &tls.Config{}
	if tcping.TLSConfig != nil {
		cfg = tcping.TLSConfig.Clone()
	}
	if cfg.ServerName == "" {
		cfg.ServerName = tcping.target.Host
	}
	if verify := cfg.VerifyConnection; verify != nil {
		cfg.VerifyConnection = func(state tls.ConnectionState) error {
			err := verify(state)
			if err != nil {
				tcping.VerificationError = err
			}
			return err
		}
	}

	stopClose := context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
	defer stopClose()
	tlsConn, err := atrustspa.Handshake(ctx, conn, cfg)
	if err != nil {
		var failure *tls.CertificateVerificationError
		if errors.As(err, &failure) {
			tcping.VerificationError = err
		}
		return 0, contextError(ctx, err)
	}
	defer tlsConn.Close()
	return time.Since(startedAt), nil
}

func contextError(ctx context.Context, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	return err
}
