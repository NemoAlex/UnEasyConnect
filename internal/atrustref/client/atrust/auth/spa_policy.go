package auth

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"

	diag "uneasyconnect/internal/diagnostic"
)

// Check the connection that delivered this exact response. A previous
// manifest, another session or a tunnel's certificate cannot vouch for it.
// A configured leaf pin takes precedence over the ordinary CA chain.
func (s *Session) spaResponsePeer(resp *http.Response, method, path string) (*x509.Certificate, string) {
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
	if len(s.spaPins) != 0 {
		if s.spaPins.Matches(leaf.Raw) {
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
