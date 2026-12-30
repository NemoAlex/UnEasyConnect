package auth

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"strings"

	diag "uneasyconnect/internal/diagnostic"
)

// loginEnv is the flat getEnv payload, separate from the ticketed reportEnv.
type loginEnv struct {
	DeviceID        string   `json:"deviceId"`
	DeviceName      string   `json:"deviceName"`
	DeviceOS        string   `json:"deviceOs"`
	DeviceOSVersion string   `json:"deviceOsVersion"`
	MAC             []string `json:"mac"`
	ModelName       string   `json:"modelName"`
	SubOS           string   `json:"subOs"`
	EDRAgentID      string   `json:"edrAgentId"`
	ClientVersion   string   `json:"clientVersion"`
}

func (s *Session) clientVersion() string {
	if v := strings.TrimPrefix(diag.Version(s.ctx), "v"); v != "" {
		return v
	}
	return "dev"
}

func (s *Session) getEnv(ctx context.Context) (string, error) {
	if !s.loginEnvReady {
		// Keep the device-only format for older or unverified gateways.
		data, err := json.Marshal(map[string]string{"deviceId": s.deviceID})
		diag.Printf(s.ctx, "atrust.get_env format=device")
		return base64.StdEncoding.EncodeToString(data), err
	}
	facts := collectEndpointFacts(nil)
	name, edr := loginDeviceInfo(ctx, facts.hostname)
	interfaces, _ := net.Interfaces()
	env := loginEnv{
		DeviceID:        s.deviceID,
		DeviceName:      name,
		DeviceOS:        facts.family,
		DeviceOSVersion: facts.version,
		MAC:             loginMACs(interfaces, physicalInterface),
		ModelName:       facts.brand, // The login field maps to device_brand, not device_model.
		SubOS:           facts.subOS,
		EDRAgentID:      edr,
		ClientVersion:   s.clientVersion(),
	}
	header, err := env.encrypt(s.signKey)
	diag.Printf(s.ctx, "atrust.get_env format=client result=%s", diag.Result(err))
	return header, err
}

func (env loginEnv) encrypt(key []byte) (string, error) {
	if len(key) != 32 {
		return "", fmt.Errorf("aTrust 登录环境加密密钥无效")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	data, err := json.Marshal(env)
	if err != nil {
		return "", err
	}
	// The getEnv wire format uses the raw signature key, a zero IV and
	// uppercase hex. The key belongs only to the current authConfig.
	padded := pkcs7Pad(data, aes.BlockSize)
	var iv [aes.BlockSize]byte
	cipher.NewCBCEncrypter(block, iv[:]).CryptBlocks(padded, padded)
	return strings.ToUpper(hex.EncodeToString(padded)), nil
}
