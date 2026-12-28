package client

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"syscall"
	"time"

	"uneasyconnect/internal/easyconnect"
	"uneasyconnect/internal/protocol"
)

// stopReconnectError preserves diagnostics while preventing unattended replay
// of interactive authentication or an uncertain password-change request.
type stopReconnectError struct{ err error }

func (e *stopReconnectError) Error() string { return e.err.Error() }
func (e *stopReconnectError) Unwrap() error { return e.err }

// cleanupError takes precedence over the connection failure: a new session
// must not be installed over routes or DNS that failed to detach.
type cleanupError struct{ err error }

func (e *cleanupError) Error() string { return "VPN cleanup failed: " + e.err.Error() }
func (e *cleanupError) Unwrap() error { return e.err }
func joinCleanup(err, cleanup error) error {
	if cleanup == nil {
		return err
	}
	return errors.Join(err, &cleanupError{cleanup})
}

func retrySession(err error) bool {
	var cleanup *cleanupError
	var stop *stopReconnectError
	if errors.As(err, &stop) || errors.Is(err, easyconnect.ErrSessionTerminated) || errors.Is(err, easyconnect.ErrCaptchaInterrupted) {
		return false
	}
	if errors.As(err, &cleanup) || errors.Is(err, context.Canceled) {
		return false
	}
	// Certificate failures must not turn into repeated authentication attempts.
	if _, ok := gatewayCertificates(err); ok {
		return false
	}
	var unknown x509.UnknownAuthorityError
	var invalid x509.CertificateInvalidError
	var hostname x509.HostnameError
	if errors.As(err, &unknown) || errors.As(err, &invalid) || errors.As(err, &hostname) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
		return false
	}
	var status *protocol.HTTPStatusError
	if errors.As(err, &status) {
		return status.Status == 502 || status.Status == 503 || status.Status == 504
	}
	var rejected *easyconnect.ChannelRejectedError
	if errors.As(err, &rejected) {
		switch rejected.Code {
		case 5, 6, 7, 8, 9:
			return true
		default:
			return false
		}
	}
	if errors.Is(err, protocol.ErrSessionExpired) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) || errors.Is(err, io.ErrClosedPipe) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var network net.Error
	return errors.As(err, &network)
}

func waitReconnect(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

type sessionAttempt func(context.Context, bool, func()) error

func runReconnect(ctx context.Context, enabled bool, out io.Writer, attempt sessionAttempt) error {
	return superviseSessions(ctx, enabled, out, attempt, waitReconnect, time.Now)
}

func superviseSessions(ctx context.Context, enabled bool, out io.Writer, attempt sessionAttempt, wait func(context.Context, time.Duration) error, now func() time.Time) error {
	delay := time.Second
	reconnecting := false
	for {
		if ctx.Err() != nil {
			return nil
		}
		var readyAt time.Time
		// Every attempt owns its complete lifecycle. Its deferred cleanup finishes
		// before we wait or create a fresh client, token, network stack and resolver.
		sessionCtx, cancel := context.WithCancel(ctx)
		err := attempt(sessionCtx, reconnecting, func() { readyAt = now() })
		cancel()
		var cleanup *cleanupError
		if errors.As(err, &cleanup) {
			return err
		}
		if ctx.Err() != nil {
			return nil
		}
		if err == nil || !enabled || !retrySession(err) {
			return err
		}
		if !readyAt.IsZero() && now().Sub(readyAt) >= time.Minute {
			delay = time.Second
		}
		fmt.Fprintf(out, "VPN disconnected (%v); session cleaned up; re-authenticating in %s. Existing application connections must reconnect.\n", err, delay)
		if err := wait(ctx, delay); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		reconnecting = true
		if delay < 30*time.Second {
			delay *= 2
			if delay > 30*time.Second {
				delay = 30 * time.Second
			}
		}
	}
}
