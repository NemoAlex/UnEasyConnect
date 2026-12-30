package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"uneasyconnect/internal/atrustspa"
	diag "uneasyconnect/internal/diagnostic"
)

const spaConfirmPath = "/controller/v1/user/notifyExchangeSPASeedOK"

type spaActivation struct {
	code, id string
	install  func(string) error
}

// The callback must persist the replacement before publishing it to new
// sockets. Never request or acknowledge an exchange on an unverified portal.
func (s *Session) EnableSPAActivation(code string, install func(string) error) {
	id := atrustspa.ActivationID(code)
	if !s.spaEnabled || id == "" || install == nil {
		return
	}
	cfg := s.client.Transport.(*http.Transport).TLSClientConfig
	if cfg == nil || cfg.InsecureSkipVerify && (cfg.VerifyConnection == nil || len(s.gatewayPins) == 0) {
		return
	}
	s.activation = &spaActivation{code: code, id: id, install: install}
}

func (s *Session) PendingSPAActivation() bool { return s.activation != nil }

// Both the outer resource and the inner module have their own result codes.
// "seed" belongs to a different model. Never accept a plaintext replacement.
func resourceSeed(body []byte) (string, string) {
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
		return "", "invalid"
	}
	if *r.Code != 0 {
		return "", "resource_error"
	}
	m := r.Data.SpaSeed
	if m == nil {
		return "", "absent"
	}
	if m.Code == nil {
		return "", "invalid"
	}
	if *m.Code != 0 {
		return "", "module_error"
	}
	if len(m.Data) == 0 {
		return "", "empty"
	}
	var ciphertext string
	if raw, ok := m.Data["spaSeed"]; ok && json.Unmarshal(raw, &ciphertext) != nil {
		return "", "invalid"
	}
	return ciphertext, "present"
}

func (s *Session) exchangeSPASeed(ctx context.Context, body []byte, requested bool) error {
	encrypted, status := resourceSeed(body)
	result := "ignored"
	defer func() { diag.Printf(s.ctx, "atrust.spa resource_seed=%s exchange=%s", status, result) }()
	a := s.activation
	if !requested || a == nil || encrypted == "" {
		return nil
	}
	if _, err := s.Snapshot(); err != nil {
		return err
	}
	seed, err := atrustspa.DecodeIssuedSeed(a.code, encrypted)
	if err != nil {
		result = "invalid"
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if a.install(seed) != nil {
		result = "save_failed"
		return nil
	}
	// From here the activation may have been consumed. A missing reply is
	// ambiguous. Do not roll back or replay the secret on the next refresh.
	s.activation = nil
	result = "unconfirmed"
	err = s.confirmSPASeed(ctx, a)
	if errors.Is(err, ErrSessionInvalid) {
		return err
	}
	if _, snapshotErr := s.Snapshot(); snapshotErr != nil {
		return snapshotErr
	}
	if err == nil {
		result = "confirmed"
	}
	return ctx.Err()
}

func (s *Session) confirmSPASeed(parent context.Context, a *spaActivation) error {
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	body, err := json.Marshal(map[string]string{"spaID": a.id, "tmpSPASeed": a.code})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.baseURL+spaConfirmPath+"?"+WithSharedParams(nil).Encode(), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.GetBody = nil
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Content-Type", "application/json;charset=utf-8")
	req.Header.Set("x-csrf-token", s.csrfToken)
	req.Header.Set("x-sdp-rid", s.rid)
	req.Header.Set("x-sdp-traceid", s.randSdpId())
	resp, err := s.request(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return ErrSessionInvalid
	}
	peer, _ := s.gatewayResponsePeer(resp, http.MethodPost, spaConfirmPath)
	if resp.StatusCode != http.StatusOK || peer == nil {
		return errors.New("SPA confirmation rejected")
	}
	const limit = 64 << 10
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	var reply struct{ Code *int }
	if err != nil || len(raw) > limit || json.Unmarshal(raw, &reply) != nil || reply.Code == nil {
		return errors.New("invalid SPA confirmation")
	}
	switch *reply.Code {
	case 0:
		return nil
	case 10000004, 75500002:
		return ErrSessionInvalid
	default:
		return errors.New("SPA confirmation failed")
	}
}
