package authchallenge

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"uneasyconnect/internal/browserlogin"
)

type CodeKind string

const (
	CodeSecondary   CodeKind = "secondary"
	CodeSMS         CodeKind = "sms"
	CodeCustomToken CodeKind = "custom-token"
	CodeBindTOTP    CodeKind = "bind-totp"
	CodeTOTP        CodeKind = "totp"
	CodeRadius      CodeKind = "radius"
	CodeDevice      CodeKind = "device"
	CodeDeviceApply CodeKind = "device-apply"
)

// The aTrust application form measures the reason like JavaScript String.length.
func ValidDeviceReason(reason string) bool {
	reason = strings.TrimSpace(reason)
	if !utf8.ValidString(reason) {
		return false
	}
	n := 0
	for _, r := range reason {
		if unicode.IsControl(r) {
			return false
		}
		n += utf16.RuneLen(r)
		if n > 1024 {
			return false
		}
	}
	return n >= 5
}

type CodeChallenge struct {
	WaitForQR     func(onScanned func()) error
	CanRebindTOTP bool
	Image         []byte
	Recipient     string
	Kind          CodeKind
	Choices       []string
	Required      int
	Message       string
}

type CodeResponse struct {
	Code string
}

type TextCaptchaChallenge struct {
	Image []byte
}

type TextCaptchaResponse struct {
	Code string
}

func (TextCaptchaChallenge) Validate(response TextCaptchaResponse) error {
	if strings.TrimSpace(response.Code) == "" {
		return fmt.Errorf("captcha code is empty")
	}
	return nil
}

type Point struct {
	X int `json:"x"`
	Y int `json:"y"`
}

type ClickCaptchaChallenge struct {
	Image []byte
}

type ClickCaptchaResponse struct {
	Points []Point
	Width  int
	Height int
}

type ExternalLoginKind string

const (
	ExternalLoginCAS    ExternalLoginKind = "cas"
	ExternalLoginOAuth2 ExternalLoginKind = "oauth2"
)

type ExternalLoginChallenge struct {
	Scan     *browserlogin.Scan
	Kind     ExternalLoginKind
	LoginURL string
}

type ExternalLoginResponse struct {
	CallbackURL string
}

type Handler interface {
	HandleCodeChallenge(CodeChallenge) (CodeResponse, error)
	HandleTextCaptcha(TextCaptchaChallenge) (TextCaptchaResponse, error)
	HandleClickCaptcha(ClickCaptchaChallenge) (ClickCaptchaResponse, error)
	HandleExternalLogin(ExternalLoginChallenge) (ExternalLoginResponse, error)
}

type HandlerFuncs struct {
	Code          func(CodeChallenge) (CodeResponse, error)
	TextCaptcha   func(TextCaptchaChallenge) (TextCaptchaResponse, error)
	ClickCaptcha  func(ClickCaptchaChallenge) (ClickCaptchaResponse, error)
	ExternalLogin func(ExternalLoginChallenge) (ExternalLoginResponse, error)
}

func (h HandlerFuncs) HandleCodeChallenge(challenge CodeChallenge) (CodeResponse, error) {
	if h.Code == nil {
		return UnsupportedHandler{}.HandleCodeChallenge(challenge)
	}
	return h.Code(challenge)
}

func (h HandlerFuncs) HandleTextCaptcha(challenge TextCaptchaChallenge) (TextCaptchaResponse, error) {
	if h.TextCaptcha == nil {
		return UnsupportedHandler{}.HandleTextCaptcha(challenge)
	}
	return h.TextCaptcha(challenge)
}

func (h HandlerFuncs) HandleClickCaptcha(challenge ClickCaptchaChallenge) (ClickCaptchaResponse, error) {
	if h.ClickCaptcha == nil {
		return UnsupportedHandler{}.HandleClickCaptcha(challenge)
	}
	return h.ClickCaptcha(challenge)
}

func (h HandlerFuncs) HandleExternalLogin(challenge ExternalLoginChallenge) (ExternalLoginResponse, error) {
	if h.ExternalLogin == nil {
		return UnsupportedHandler{}.HandleExternalLogin(challenge)
	}
	return h.ExternalLogin(challenge)
}

type UnsupportedHandler struct{}

func (UnsupportedHandler) HandleCodeChallenge(challenge CodeChallenge) (CodeResponse, error) {
	return CodeResponse{}, fmt.Errorf("unsupported authentication code challenge: %s", challenge.Kind)
}

func (UnsupportedHandler) HandleTextCaptcha(TextCaptchaChallenge) (TextCaptchaResponse, error) {
	return TextCaptchaResponse{}, fmt.Errorf("unsupported text captcha challenge")
}

func (UnsupportedHandler) HandleClickCaptcha(ClickCaptchaChallenge) (ClickCaptchaResponse, error) {
	return ClickCaptchaResponse{}, fmt.Errorf("unsupported click captcha challenge")
}

func (UnsupportedHandler) HandleExternalLogin(challenge ExternalLoginChallenge) (ExternalLoginResponse, error) {
	return ExternalLoginResponse{}, fmt.Errorf("unsupported external login challenge: %s", challenge.Kind)
}
