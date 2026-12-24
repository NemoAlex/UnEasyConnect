package atrust

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

var (
	ErrOrigin  = errors.New("atrust: expected HTTPS gateway origin")
	ErrTLS     = errors.New("atrust: gateway certificate verification failed")
	ErrGateway = errors.New("atrust: unavailable or invalid gateway configuration")
	ErrDomain  = errors.New("atrust: missing or ambiguous password domain")
)

// Domains lists exact password login domains in gateway order.
// An empty string represents an explicit default domain.
type Domains []string

// ValidateSelection rejects unknown domains and never guesses a default.
func (d Domains) ValidateSelection(domain string) error {
	if !slices.Contains(d, domain) {
		return ErrDomain
	}
	return nil
}

// ProbePasswordDomains requests public configuration only. It sends no
// credentials or device identity and accepts only system-trusted HTTPS.
func ProbePasswordDomains(ctx context.Context, gateway string) (Domains, error) {
	tr := &http.Transport{
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
		DisableCompression:     true,
		MaxResponseHeaderBytes: 64 << 10,
	}
	defer tr.CloseIdleConnections()
	return probe(ctx, gateway, tr)
}

func probe(ctx context.Context, gateway string, tr http.RoundTripper) (Domains, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	u, err := url.Parse(gateway)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" ||
		u.ForceQuery || u.Fragment != "" || (u.EscapedPath() != "" && u.EscapedPath() != "/") {
		return nil, ErrOrigin
	}
	u.Path = "/passport/v1/public/authConfig"
	u.RawQuery = "needTicket=0"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, ErrOrigin
	}
	client := http.Client{
		Transport:     tr,
		Timeout:       15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var certErr *tls.CertificateVerificationError
		if errors.As(err, &certErr) {
			return nil, ErrTLS
		}
		return nil, ErrGateway
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, ErrGateway
	}
	const limit = 1 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil || len(body) > limit || !utf8.Valid(body) {
		return nil, ErrGateway
	}
	var config struct {
		Code *int
		Data struct {
			AntiMITM           json.RawMessage `json:"antiMITMAttackData"`
			AuthServerInfoList []struct {
				AuthType    string
				LoginDomain *string
			}
		}
	}
	if json.Unmarshal(body, &config) != nil || config.Code == nil || *config.Code != 0 {
		return nil, ErrGateway
	}
	// Never continue when the gateway asks for additional proof.
	if len(config.Data.AntiMITM) != 0 {
		return nil, ErrUnsupported
	}
	var domains Domains
	seen := make(map[string]bool)
	for _, info := range config.Data.AuthServerInfoList {
		if info.AuthType != "auth/psw" {
			continue
		}
		if info.LoginDomain == nil {
			return nil, ErrDomain
		}
		domain := *info.LoginDomain
		if seen[domain] || strings.IndexFunc(domain, unicode.IsControl) >= 0 {
			return nil, ErrDomain
		}
		domains = append(domains, domain)
		seen[domain] = true
	}
	if len(domains) == 0 {
		return nil, ErrDomain
	}
	return domains, nil
}
