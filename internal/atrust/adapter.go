package atrust

import (
	ref "uneasyconnect/internal/atrustref/client/atrust"
	"uneasyconnect/internal/atrustref/client/atrust/auth"
	"uneasyconnect/internal/atrustref/client/authchallenge"
)

// Keep the reference implementation behind the aTrust boundary. These
// types describe the public discovery result and interactive password flow.
type AuthInfo = auth.AuthInfo
type PasswordChange = auth.PasswordChange
type PasswordPolicy = auth.PasswordPolicy

var ErrPasswordChange = auth.ErrPasswordChange

func IsScan(kind string) bool                     { return auth.IsScan(kind) }
func BrowserLogin(kind string) bool               { return auth.BrowserLogin(kind) }
func SMSPhone(input string) (string, error)       { return auth.SMSPhone(input) }
func ValidateNewUsername(name string) error       { return auth.ValidateNewUsername(name) }
func ValidDeviceReason(value string) bool         { return authchallenge.ValidDeviceReason(value) }
func NodeTLSErrors(err error) []*ref.NodeTLSError { return ref.NodeTLSErrors(err) }
