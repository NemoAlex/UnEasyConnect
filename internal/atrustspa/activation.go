package atrustspa

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"sync/atomic"
	"time"
)

const (
	spaSeedTypeActivation = 1
)

// V3 activation codes have a five-character ID and a check character.
// A direct (shared or reusable) code must never be sent to the exchange API.
func ActivationID(code string) string {
	const alphabet = "123456789abcdefghijkmnpqrstuvwxyz"
	if len(code) != 10 {
		return ""
	}
	check := 11
	for i := range 9 {
		n := strings.IndexByte(alphabet, code[i])
		if n < 0 {
			return ""
		}
		check ^= n
	}
	if code[9] != alphabet[check%len(alphabet)] {
		return ""
	}
	return code[:5]
}

// DecodeIssuedSeed accepts only the encrypted spaSeed from an authenticated
// controller response. The desktop uses ASCII hex slices of the activation
// digest for AES-256-CBC. The wire format has no independent authenticator.
func DecodeIssuedSeed(code, encrypted string) (string, error) {
	if ActivationID(code) == "" || len(encrypted) == 0 || len(encrypted) > 2*(128+aes.BlockSize) || len(encrypted)%(2*aes.BlockSize) != 0 {
		return "", errInvalidSPACode
	}
	buf, err := hex.DecodeString(encrypted)
	if err != nil {
		return "", errInvalidSPACode
	}
	defer clear(buf)
	digest := sha256.Sum256([]byte(code))
	material := []byte(hex.EncodeToString(digest[:]))
	defer clear(material)
	block, err := aes.NewCipher(material[:32])
	if err != nil {
		return "", errInvalidSPACode
	}
	cipher.NewCBCDecrypter(block, material[48:]).CryptBlocks(buf, buf)
	n := int(buf[len(buf)-1])
	if n == 0 || n > aes.BlockSize || !bytes.Equal(buf[len(buf)-n:], bytes.Repeat([]byte{byte(n)}, n)) {
		return "", errInvalidSPACode
	}
	seed := string(buf[:len(buf)-n])
	if !validIssuedSeed(seed) || seed == code {
		return "", errInvalidSPACode
	}
	return seed, nil
}

func validIssuedSeed(seed string) bool {
	if len(seed) < 10 || len(seed) > 128 {
		return false
	}
	for _, ch := range seed {
		if ch <= ' ' || ch > '~' || ch == ':' {
			return false
		}
	}
	_, err := spaGenerateTOTPAt(seed, time.Now())
	return err == nil
}

// Each dial captures a single generation for UDP, retries and ClientHello.
// Switching generations also discards the activation code's throttle records.
type Dialer struct {
	current atomic.Pointer[spaDialer]
}

// InstallIssuedSeed runs at startup or after a successful local save.
// The exchanged credential retains the original ID, with type zero.
func (d *Dialer) InstallIssuedSeed(seed string) error {
	old := d.current.Load()
	id := ActivationID(old.seedRaw)
	if id == "" || !validIssuedSeed(seed) || seed == old.seedRaw {
		return errors.New("SPA 换发凭据无效")
	}
	next := &spaDialer{
		seedRaw: seed + " 0 " + id, deviceID: old.deviceID, deviceName: old.deviceName,
		base: old.base, knocks: make(map[string]*knockRecord),
	}
	old.retired.Store(true)
	d.current.Store(next)
	return nil
}
