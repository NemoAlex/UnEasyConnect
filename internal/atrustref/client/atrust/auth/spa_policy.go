package auth

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"uneasyconnect/internal/atrustref/log"
	diag "uneasyconnect/internal/diagnostic"
	"uneasyconnect/internal/protocol"
)

const spaConfigPath = "/passport/v1/public/spaConfig"

type SPAPolicy struct {
	session          *Session
	ProxyAddresses   []string
	TPResources      []SPAResource
	PeriodTimeSecs   int64
	DurationTimeSecs int64
}

func (p *SPAPolicy) BelongsTo(s *Session) bool {
	return p != nil && s != nil && p.session == s
}

type SPAResource struct {
	AccessModel    string   `json:"accessModel"`
	EnableDNSProxy bool     `json:"enableDNSProxy"`
	EnableLan      bool     `json:"enableLan"`
	EnableWan      bool     `json:"enableWan"`
	LAN            []string `json:"lan"`
	WAN            []string `json:"wan"`
	Domain         string   `json:"domain"`
	SubAddress     []string `json:"subAddress"`
	TPWebAlias     []string `json:"tpWebAlias"`
}

func (s *Session) SPAConfig(ctx context.Context, refresh bool) (*SPAPolicy, error) {
	if !s.spaEnabled {
		return nil, errors.New("aTrust SPA is not enabled")
	}
	log.Println("Perform GET /passport/v1/public/spaConfig")

	params := WithSharedParams(url.Values{"needTicket": {"0"}})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.baseURL+spaConfigPath+"?"+params.Encode(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("x-csrf-token", s.csrfToken)
	req.Header.Set("x-sdp-rid", s.rid)
	req.Header.Set("x-sdp-traceid", s.randSdpId())

	resp, err := s.request(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return nil, fmt.Errorf("%w: spaConfig HTTP %d", ErrSessionInvalid, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("aTrust spaConfig: %w", &protocol.HTTPStatusError{Status: resp.StatusCode})
	}
	const maxSize = 4 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSize+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxSize {
		return nil, errors.New("aTrust spaConfig response exceeds size limit")
	}

	// Error responses may carry a string or an array in data. Handle the
	// session status before attempting to decode a successful policy.
	var re struct {
		Code *int            `json:"code"`
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(body, &re); err != nil || re.Code == nil {
		return nil, errors.New("invalid aTrust spaConfig response")
	}
	if *re.Code != 0 {
		if *re.Code == 10000004 || *re.Code == 75500002 {
			return nil, fmt.Errorf("%w: spaConfig code %d", ErrSessionInvalid, *re.Code)
		}
		return nil, fmt.Errorf("spaConfig failed with code %d", *re.Code)
	}

	var data gatewayPolicyFields
	if len(re.Data) != 0 && json.Unmarshal(re.Data, &data) != nil {
		return nil, errors.New("invalid aTrust spaConfig data")
	}
	leaf, origin := s.gatewayResponsePeer(resp, http.MethodGet, spaConfigPath)
	device, outer := data.keyClaims()
	peerCert := spaLeafClaim(leaf, data.AntiMITM)
	rawEnvelope := bytes.TrimSpace(data.UDPSPA)
	status := "absent"
	if len(rawEnvelope) != 0 && !bytes.Equal(rawEnvelope, []byte("null")) {
		status = spaPolicyEnvelopeStatus(rawEnvelope)
	}
	emit := func(verification, action string) {
		diag.Printf(s.ctx, "atrust.spa source=spaConfig refresh=%t policy=%s origin=%s peer_cert=%s device_key=%s outer_key=%s verification=%s action=%s",
			refresh, status, origin, peerCert, device, outer, verification, action)
	}

	if leaf == nil {
		emit("untrusted", "rejected")
		return nil, fmt.Errorf("aTrust SPA policy response: %s", origin)
	}
	switch status {
	case "absent":
		emit("absent", "ignored")
		return nil, nil
	case "reported_disabled":
		emit("unverified_disable", "ignored")
		return nil, nil
	case "invalid":
		emit("invalid_envelope", "rejected")
		return nil, errors.New("invalid aTrust SPA policy envelope")
	case "incomplete":
		emit("incomplete", "rejected")
		return nil, errors.New("incomplete aTrust SPA policy envelope")
	}

	var envelope struct {
		Enable        *gatewayFlag `json:"enable"`
		EncryptedConf string       `json:"encryptedConf"`
		Sign          string       `json:"sign"`
	}
	if err := json.Unmarshal(rawEnvelope, &envelope); err != nil {
		emit("invalid_envelope", "rejected")
		return nil, errors.New("invalid aTrust SPA policy envelope")
	}
	if device != "match" && device != "anti_mitm_only" {
		emit("key_error", "rejected")
		return nil, fmt.Errorf("aTrust SPA policy device key: %s", device)
	}
	if err := verifySPAAntiMITM(leaf, data.AntiMITM); err != nil {
		emit("anti_mitm_failed", "rejected")
		return nil, errors.New("aTrust SPA policy anti-MITM check failed")
	}

	decrypted, err := decryptSPAPolicy(data.AntiMITM.DevicePubKeyMod, data.AntiMITM.DevicePubKeyExp, envelope.EncryptedConf)
	if err != nil {
		emit("decrypt_failed", "rejected")
		return nil, err
	}
	if err := verifySPAPolicySignature(data.AntiMITM.DevicePubKeyMod, data.AntiMITM.DevicePubKeyExp, decrypted, envelope.Sign); err != nil {
		emit("bad_signature", "rejected")
		return nil, err
	}

	var inner struct {
		UDPSPA struct {
			DurationTimeSecs int64 `json:"durationTimeSecs"`
			PeriodTimeSecs   int64 `json:"periodTimeSecs"`
		} `json:"udpSpa"`
		ProxyAddresses []string      `json:"proxyAddresses"`
		TPResource     []SPAResource `json:"tpResource"`
	}
	if err := json.Unmarshal(decrypted, &inner); err != nil || inner.ProxyAddresses == nil {
		emit("invalid_payload", "rejected")
		return nil, errors.New("invalid aTrust SPA decrypted policy")
	}
	emit("ok", "verified")
	return &SPAPolicy{
		session:          s,
		ProxyAddresses:   inner.ProxyAddresses,
		TPResources:      inner.TPResource,
		PeriodTimeSecs:   inner.UDPSPA.PeriodTimeSecs,
		DurationTimeSecs: inner.UDPSPA.DurationTimeSecs,
	}, nil
}

func verifySPAAntiMITM(leaf *x509.Certificate, data antiMITMAttackData) error {
	if data.Enable != 0 && data.Enable != 1 {
		return errors.New("invalid anti-MITM enable flag")
	}
	if data.Enable == 1 || data.Challenge != "" || data.EncryptedChallenge != "" {
		if err := verifySangforChallenge(data); err != nil {
			return err
		}
	}
	if data.Enable == 1 || data.MITMSignature != "" {
		if err := verifySangforMITMSignature(data); err != nil {
			return err
		}
	}
	if data.Enable == 1 {
		if leaf == nil {
			return errors.New("missing TLS leaf certificate")
		}
		if err := verifySangforCertificateIdentity([]*x509.Certificate{leaf}, data); err != nil {
			return err
		}
	}
	return nil
}

func decryptSPAPolicy(mod, exp, encryptedHex string) ([]byte, error) {
	if mod == "" || exp == "" || encryptedHex == "" {
		return nil, errors.New("incomplete aTrust SPA ciphertext material")
	}
	if len(encryptedHex)%2 == 1 {
		encryptedHex = "0" + encryptedHex
	}
	cipherBytes, err := hex.DecodeString(encryptedHex)
	if err != nil || len(cipherBytes) == 0 || len(cipherBytes)%aes.BlockSize != 0 {
		return nil, errors.New("invalid aTrust SPA ciphertext")
	}
	material := sha256.Sum256([]byte(mod + exp + sangforChallengeSalt))
	block, err := aes.NewCipher(material[:aes.BlockSize])
	if err != nil {
		return nil, errors.New("initialize aTrust SPA cipher failed")
	}
	plain := make([]byte, len(cipherBytes))
	cipher.NewCBCDecrypter(block, material[aes.BlockSize:]).CryptBlocks(plain, cipherBytes)
	end := bytes.LastIndexByte(plain, '}')
	if end < 0 || len(plain)-(end+1) > aes.BlockSize || !validSPAPadding(plain[end+1:]) {
		return nil, errors.New("invalid aTrust SPA plaintext padding")
	}
	trimmed := bytes.TrimLeft(plain[:end+1], " \t\r\n")
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, errors.New("invalid aTrust SPA plaintext format")
	}
	return plain[:end+1], nil
}

func validSPAPadding(pad []byte) bool {
	if len(pad) == 0 {
		return true
	}
	if len(pad) > aes.BlockSize {
		return false
	}
	pkcs := byte(len(pad))
	allPKCS, allZero, allSpace := true, true, true
	for _, b := range pad {
		if b != pkcs {
			allPKCS = false
		}
		if b != 0 {
			allZero = false
		}
		if b != ' ' {
			allSpace = false
		}
	}
	return allPKCS || allZero || allSpace
}

func verifySPAPolicySignature(mod, exp string, decrypted []byte, signHex string) error {
	if len(signHex) != sha256.Size*2 {
		return errors.New("invalid aTrust SPA signature format")
	}
	if _, err := hex.DecodeString(signHex); err != nil {
		return errors.New("invalid aTrust SPA signature encoding")
	}
	key := sangforDerivedSignatureKey(mod, exp, string(decrypted))
	expected := sangforHMAC(key, decrypted)
	actual := strings.ToUpper(signHex)
	if subtle.ConstantTimeCompare([]byte(expected), []byte(actual)) != 1 {
		return errors.New("aTrust SPA policy signature mismatch")
	}
	return nil
}

// Check the connection that delivered this exact response. A previous
// manifest, another session or a tunnel's certificate cannot vouch for it.
// A configured leaf pin takes precedence over the ordinary CA chain.
func (s *Session) gatewayResponsePeer(resp *http.Response, method, path string) (*x509.Certificate, string) {
	if resp == nil || resp.Request == nil || resp.Request.Method != method {
		return nil, "wrong_source"
	}
	u := resp.Request.URL
	if u == nil || u.Scheme != "https" || u.User != nil || !strings.EqualFold(u.Host, s.baseHost) ||
		(resp.Request.Host != "" && !strings.EqualFold(resp.Request.Host, s.baseHost)) ||
		u.EscapedPath() != path || resp.Request.Response != nil {
		return nil, "wrong_source"
	}
	state := resp.TLS
	if state == nil || !state.HandshakeComplete || len(state.PeerCertificates) == 0 ||
		state.PeerCertificates[0] == nil || len(state.PeerCertificates[0].Raw) == 0 {
		return nil, "missing_peer"
	}
	leaf := state.PeerCertificates[0]
	if len(s.gatewayPins) != 0 {
		if s.gatewayPins.Matches(leaf.Raw) {
			return leaf, "pin"
		}
		return nil, "pin_mismatch"
	}
	for _, chain := range state.VerifiedChains {
		if len(chain) != 0 && leaf.Equal(chain[0]) && leaf.VerifyHostname(u.Hostname()) == nil {
			return leaf, "ca"
		}
	}
	return nil, "unverified"
}

// Keep observations scoped to one response. In particular, the login key
// stored by the session must never fill in a missing resource response key.
type gatewayPolicyFields struct {
	PubKey    string             `json:"pubKey"`
	PubKeyExp string             `json:"pubKeyExp"`
	AntiMITM  antiMITMAttackData `json:"antiMITMAttackData"`
	UDPSPA    json.RawMessage    `json:"udpSpa"`
	CertInfo  json.RawMessage    `json:"certInfo"`
}

// Observe only the top-level data alongside appList. Nested app settings,
// resource domains and the appList module itself are not policy envelopes.
func (s *Session) inspectResourceSPA(body []byte, refresh bool, leaf *x509.Certificate, origin string) {
	var r struct {
		Code *int                `json:"code"`
		Data gatewayPolicyFields `json:"data"`
	}
	if json.Unmarshal(body, &r) == nil && r.Code != nil && *r.Code == 0 && len(r.Data.UDPSPA) != 0 {
		s.inspectSPAPolicy("clientResource", refresh, leaf, origin, r.Data)
	}
}

// Certificate and key equality are observations only. Neither authenticates
// encryptedConf, sign, or even the enable bit. Do not persist any inputs.
func (s *Session) inspectSPAPolicy(source string, refresh bool, leaf *x509.Certificate, origin string, policy gatewayPolicyFields) {
	device, outer := policy.keyClaims()
	diag.Printf(s.ctx, "atrust.spa source=%s refresh=%t policy=%s origin=%s peer_cert=%s device_key=%s outer_key=%s verification=unsupported action=ignored",
		source, refresh, spaPolicyEnvelopeStatus(policy.UDPSPA), origin, spaLeafClaim(leaf, policy.AntiMITM), device, outer)
}

func spaLeafClaim(leaf *x509.Certificate, data antiMITMAttackData) string {
	if leaf == nil {
		return "unchecked"
	}
	if data.RSACert == "" && data.SM2EncCert == "" {
		return "absent"
	}
	encoded := base64.StdEncoding.EncodeToString(leaf.Raw)
	if encoded == data.RSACert || encoded == data.SM2EncCert {
		return "match"
	}
	return "different"
}

type spaWireKey struct {
	Mod string `json:"devicePubKeyMod"`
	Exp string `json:"devicePubKeyExp"`
}

func (k spaWireKey) complete() bool { return k.Mod != "" && k.Exp != "" }

// Compare exact wire strings only. Never assemble a key from two different
// sources or infer a signing role from a match.
func (p gatewayPolicyFields) keyClaims() (device, outer string) {
	var cert spaWireKey
	mitm := spaWireKey{p.AntiMITM.DevicePubKeyMod, p.AntiMITM.DevicePubKeyExp}
	top := spaWireKey{p.PubKey, p.PubKeyExp}
	switch {
	case len(p.CertInfo) != 0 && json.Unmarshal(p.CertInfo, &cert) != nil:
		cert = spaWireKey{} // Unmarshal can leave partially decoded fields.
		device = "invalid"
	case (cert.Mod == "") != (cert.Exp == "") || (mitm.Mod == "") != (mitm.Exp == ""):
		device = "incomplete"
	case cert.Mod == "" && mitm.Mod == "":
		device = "absent"
	case cert.Mod == "":
		device = "anti_mitm_only"
	case mitm.Mod == "":
		device = "cert_info_only"
	case cert == mitm:
		device = "match"
	default:
		device = "different"
	}
	switch {
	case top == (spaWireKey{}):
		outer = "absent"
	case !top.complete():
		outer = "incomplete"
	case !cert.complete() && !mitm.complete():
		outer = "unpaired"
	case top == cert && top == mitm:
		outer = "matches_both"
	case top == cert:
		outer = "matches_cert_info"
	case top == mitm:
		outer = "matches_anti_mitm"
	default:
		outer = "different"
	}
	return device, outer
}
