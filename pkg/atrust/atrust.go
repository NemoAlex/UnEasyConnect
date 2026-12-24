// Package atrust exposes pre-login checks and manual challenges only.
// It never authenticates a user, enrolls a device or opens a tunnel.
package atrust

import (
	"context"
	"encoding/hex"
	"errors"
	"net"
	"strings"

	"uneasyconnect/internal/atrustref/client/authchallenge"
)

var (
	ErrDevice      = errors.New("atrust: explicit device ID and unicast MAC addresses required")
	ErrUnsupported = errors.New("atrust: unsupported authentication challenge")
	ErrCode        = errors.New("atrust: invalid manual code")
	ErrPrompt      = errors.New("atrust: manual code unavailable")
)

// Device must come from the organization's device enrollment process.
type Device struct {
	ID           string
	MACAddresses []string
}

// Validate checks syntax only. It cannot establish ownership or enrollment.
func (d Device) Validate() error {
	if len(d.ID) != 32 || strings.Trim(d.ID, "0") == "" || len(d.MACAddresses) == 0 {
		return ErrDevice
	}
	if _, err := hex.DecodeString(d.ID); err != nil {
		return ErrDevice
	}
	for _, addr := range d.MACAddresses {
		mac, err := net.ParseMAC(addr)
		if err != nil || len(mac) != 6 || mac[0]&1 != 0 || mac.String() == "00:00:00:00:00:00" {
			return ErrDevice
		}
	}
	return nil
}

type CodeKind = authchallenge.CodeKind
type Challenge = authchallenge.CodeChallenge
type CodeHandler = authchallenge.Handler

const (
	SMS  = authchallenge.CodeSMS
	TOTP = authchallenge.CodeTOTP
)

// Prompt must honor ctx cancellation. It only receives the kind, never gateway text.
type Prompt func(ctx context.Context, kind CodeKind) (string, error)

// NewCodeHandler binds one prompt to one attempt. The caller must cancel ctx
// when the attempt ends. No code is cached, logged or submitted here.
func NewCodeHandler(ctx context.Context, prompt Prompt) CodeHandler {
	return authchallenge.HandlerFuncs{Code: func(ch Challenge) (authchallenge.CodeResponse, error) {
		var empty authchallenge.CodeResponse
		if err := ctx.Err(); err != nil {
			return empty, err
		}
		if (ch.Kind != SMS && ch.Kind != TOTP) || len(ch.Image) != 0 || len(ch.Choices) != 0 || ch.WaitForQR != nil || ch.Required != 0 {
			return empty, ErrUnsupported
		}
		if prompt == nil {
			return empty, ErrPrompt
		}
		code, err := prompt(ctx, ch.Kind)
		if ctx.Err() != nil {
			return empty, ctx.Err()
		}
		if err != nil {
			if errors.Is(err, context.Canceled) {
				return empty, context.Canceled
			}
			if errors.Is(err, context.DeadlineExceeded) {
				return empty, context.DeadlineExceeded
			}
			return empty, ErrPrompt
		}
		if code == "" || strings.Trim(code, "0123456789") != "" || (ch.Kind == TOTP && len(code) != 6) {
			return empty, ErrCode
		}
		return authchallenge.CodeResponse{Code: code}, nil
	}}
}
