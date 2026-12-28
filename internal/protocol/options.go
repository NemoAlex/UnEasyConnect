package protocol

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"uneasyconnect/internal/browserlogin"
)

// HTTPStatusError never includes the response body, raw headers or URL.
type HTTPStatusError struct {
	Status     int
	RetryAfter time.Duration
}

func (e *HTTPStatusError) Error() string { return fmt.Sprintf("VPN HTTP status %d", e.Status) }

type Dialer interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}

var ErrSwitchCaptcha = errors.New("switch captcha mode")
var ErrRefreshCaptcha = errors.New("refresh captcha")

// MaskPhone returns only a validated suffix, never raw gateway text.
func MaskPhone(phone string) string {
	phone = strings.TrimSpace(phone)
	if len(phone) < 5 || strings.Trim(phone, "0123456789+* -()") != "" {
		return ""
	}
	suffix := phone[len(phone)-4:]
	if strings.Trim(suffix, "0123456789") != "" {
		return ""
	}
	return "****" + suffix
}

type Challenge struct {
	OpenCAS          func(context.Context) (string, error) // Optional isolated login window for this gateway.
	WaitForQR        func(onScanned func()) error          // Wait for phone approval while displaying the QR code.
	ResendSMS        func() (SMSResendStatus, error)       // Only for an explicit action during this challenge.
	SMSStatus        SMSResendStatus
	CodeExpiresAt    time.Time // Optional gateway deadline, independent of resend cooldown.
	CanSwitchCaptcha bool
	Message          string
	CanRebindTOTP    bool
	LoginURL         string
	Scan             *browserlogin.Scan
	Recipient        string
	Kind             string
	Image            []byte
	Choices          []string // Ordered labels. Return one-based indices separated by commas.
	Required         int
	RememberDomain   *bool // Optional preference returned with an interactive domain selection.
}
type ChallengeHandler func(context.Context, Challenge) (string, error)
type Options struct {
	NonInteractive   bool // Do not initiate challenges requiring human input.
	DisableSMS       bool // Headless CLI can solve a web captcha but cannot enter an SMS code.
	ChallengeHandler ChallengeHandler
	TOTPSecret       string
	TOTPProvider     func(context.Context) (string, error)
	UnlockCert       func(string) (*tls.Certificate, error)
	CertificateLogin bool
	Certificate      *tls.Certificate
	HID              *DeviceIdentity
	Server           string
	Dialer           Dialer
	Timeout          time.Duration
	Insecure         bool
	RootCAs          *x509.CertPool
	Fingerprints     Fingerprints
}

// DeviceIdentity holds the EasyConnect hardware identification fields sent
// during HID verification (login_hid.csp) and registration (submithid.csp).
// Callers must never expose these fields in error messages or logs.
type DeviceIdentity struct {
	HID      string // Single 32-char uppercase hex identifier (submithid.csp).
	AllHID   string // 1..5 concatenated 32-char uppercase hex identifiers (login_hid.csp).
	MAC      string // Lowercase hyphen-separated MAC address ("xx-xx-xx-xx-xx-xx").
	HostName string // Standard Base64-encoded hostname.
}

// SMSResendStatus contains only local messages. Disabled applies to sending,
// never to submitting a code that the user already has.
type SMSResendStatus struct {
	Message      string
	RetryAt      time.Time
	Disabled     bool
	RequiresSend bool // A different or newly bound recipient needs a confirmed send first.
}

var ErrSessionExpired = errors.New("VPN session expired")

// Validate checks common connection settings without allocating a transport.
func (o Options) Validate() (*url.URL, string, error) {
	u, err := url.Parse(o.Server)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return nil, "", errors.New("server must be https://host[:port]")
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return nil, "", errors.New("invalid server port")
	}
	if o.Dialer == nil || o.Timeout <= 0 {
		return nil, "", errors.New("proxy dialer and positive timeout required")
	}
	return u, port, nil
}
