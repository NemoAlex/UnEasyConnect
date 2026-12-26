package auth

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"uneasyconnect/internal/easyconnect"
)

// CheckSPAAccess staggers only the public manifest GETs. Never race or
// automatically replay login requests. All attempts share a five-second budget.
func (s *Session) CheckSPAAccess(parent context.Context) error {
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	type result struct {
		manifest []byte
		err      error
	}
	results := make(chan result, 3)
	for i := range 3 {
		go func() {
			if i > 0 {
				select {
				case <-ctx.Done():
					return
				case <-time.After(time.Duration(i) * time.Second):
				}
			}
			body, err := s.serverVersionInfo(ctx)
			results <- result{body, err}
		}()
	}
	var failure error
	for range 3 {
		select {
		case <-ctx.Done():
			if parent.Err() != nil {
				return parent.Err()
			}
			return fmt.Errorf("SPA 接入检测超时，请检查网关、网络和安全码: %w", ctx.Err())
		case r := <-results:
			err := r.err
			if err == nil {
				return checkSPAManifest(r.manifest)
			}
			var cert *tls.CertificateVerificationError
			var pin *easyconnect.FingerprintMismatch
			if errors.As(err, &cert) || errors.As(err, &pin) {
				return err
			}
			failure = err
		}
	}
	return fmt.Errorf("SPA 接入检测失败，请检查网关、网络和安全码: %w", failure)
}

// A reachable HTTPS server can still be the wrong product. Check the same
// marker as the desktop client before login, in addition to TLS verification.
func checkSPAManifest(body []byte) error {
	var m struct {
		Code *int
		Data struct{ Server string }
	}
	if json.Unmarshal(body, &m) != nil || m.Code == nil || *m.Code != 0 || !strings.Contains(m.Data.Server, "aTrust") {
		return errors.New("SPA 接入检测未识别到 aTrust 网关，请核对网关地址")
	}
	return nil
}

// Inspect the envelope for diagnostics only. Even enable=0 is untrusted
// and must not revoke a previously verified policy. Never retain the payload
// or include values from it in an error or a diagnostic.
func spaPolicyEnvelopeStatus(raw json.RawMessage) string {
	var envelope struct {
		Enable        *gatewayFlag `json:"enable"`
		EncryptedConf string       `json:"encryptedConf"`
		Sign          string       `json:"sign"`
	}
	if json.Unmarshal(raw, &envelope) != nil {
		return "invalid"
	}
	if envelope.Enable != nil && !*envelope.Enable {
		return "reported_disabled"
	}
	if strings.TrimSpace(envelope.EncryptedConf) == "" || strings.TrimSpace(envelope.Sign) == "" {
		return "incomplete"
	}
	return "encrypted"
}

// A resource module can be returned even when it wasn't requested.
// Its presence alone proves neither that the current code is temporary
// nor that a replacement was issued. Never log the module or acknowledge it.
func spaResourceSeedStatus(body []byte) string {
	var r struct {
		Code *int
		Data struct {
			SpaSeed *struct {
				Code *int
				Data map[string]json.RawMessage
			}
		}
	}
	if json.Unmarshal(body, &r) != nil || r.Code == nil {
		return "invalid"
	}
	if *r.Code != 0 {
		return "resource_error"
	}
	module := r.Data.SpaSeed
	if module == nil {
		return "absent"
	}
	if module.Code == nil {
		return "invalid"
	}
	if *module.Code != 0 {
		return "module_error"
	}
	if len(module.Data) == 0 {
		return "empty"
	}
	return "present"
}
