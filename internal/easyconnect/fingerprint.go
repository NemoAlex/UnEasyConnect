package easyconnect

import (
	"time"

	"uneasyconnect/internal/protocol"
)

type Fingerprints = protocol.Fingerprints
type FingerprintMismatch = protocol.FingerprintMismatch
type GatewayCertificate = protocol.GatewayCertificate

func ParseFingerprints(v string) (Fingerprints, error) { return protocol.ParseFingerprints(v) }
func NewGatewayCertificate(role string, der []byte, start, end time.Time) GatewayCertificate {
	return protocol.NewGatewayCertificate(role, der, start, end)
}
