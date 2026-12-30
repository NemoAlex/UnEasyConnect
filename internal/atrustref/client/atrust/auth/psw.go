package auth

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"fmt"
	"math/big"
	"strconv"
	"strings"

	"uneasyconnect/internal/atrustref/log"
	diag "uneasyconnect/internal/diagnostic"
)

type PasswordLogin struct {
	Username      string
	Password      string
	Domain        string
	GraphCodeFile string
}

func (m PasswordLogin) AuthType() string {
	return "auth/psw"
}

func (m PasswordLogin) LoginDomain() string {
	return m.Domain
}

func (m PasswordLogin) login(s *Session, _ AuthInfo) error {
	return s.loginAuthPsw(m.Username, m.Password, m.Domain, m.GraphCodeFile)
}

func (s *Session) loginAuthPsw(username, password, loginDomain, graphCodeFile string) error {
	process := func(graphCheckCode string) (int, error) {
		return s.pswImpl(username, password, loginDomain, graphCheckCode)
	}
	return s.withGraphCheckCode(process, graphCodeFile)
}

func (s *Session) pswImpl(username, password, loginDomain, graphCheckCode string) (int, error) {
	log.Println("Perform POST /passport/v1/auth/psw")

	N, ok := new(big.Int).SetString(s.pubKey, 16)
	if !ok {
		return 0, fmt.Errorf("invalid RSA public key modulus")
	}
	E, err := strconv.Atoi(s.pubKeyExp)
	if err != nil || E <= 0 {
		return 0, fmt.Errorf("invalid RSA public key exponent %q", s.pubKeyExp)
	}
	pub := &rsa.PublicKey{N: N, E: E}

	msg := []byte(password + "_" + s.antiReplayRand)
	cipherBytes, err := encryptPKCS1v15Chunks(pub, msg)
	if err != nil {
		return 0, err
	}
	encryptedPwd := hex.EncodeToString(cipherBytes)

	s.username = username + "@" + loginDomain
	data := map[string]interface{}{
		"username":    s.username,
		"password":    encryptedPwd,
		"rememberPwd": "0",
	}

	if graphCheckCode != "" {
		data["graphCheckCode"] = graphCheckCode
	}
	return s.primaryStep("auth/psw", data)
}

func (s *Session) primaryStep(path string, payload map[string]any) (int, error) {
	var r stepResponse
	if err := s.passportJSON(path, nil, payload, &r); err != nil {
		return 0, err
	}
	if r.Code == nil {
		return 0, fmt.Errorf("aTrust %s 缺少结果码", path)
	}
	if path == "auth/psw" {
		_, submitted := payload["graphCheckCode"]
		diag.Printf(s.ctx, "atrust.password captcha_submitted=%t captcha_required=%t reused=%t report_env=%t next=%s",
			submitted, r.Data.GraphCheckCodeEnable == 1, *r.Code == alreadyLoggedIn, bool(r.Data.Env.Need), diag.Endpoint(r.Data.NextService))
	}
	if *r.Code == alreadyLoggedIn {
		s.reusedLogin = true
		s.nextStep = authStep{}
		return 0, nil
	}
	if r.Data.GraphCheckCodeEnable == 1 {
		if r.Data.AntiReplayRand != "" {
			s.antiReplayRand = r.Data.AntiReplayRand
		}
		return 1, nil
	}
	if *r.Code != 0 {
		if path == "auth/psw" && *r.Code == 75500000 && (strings.Contains(r.Message, "设备授权") || strings.Contains(r.Message, "接入授权") || strings.Contains(strings.ToLower(r.Message), "license")) {
			return 0, fmt.Errorf("aTrust VPN 服务器提示设备授权异常（75500000），请管理员核对接入授权状态及并发数")
		}
		return 0, fmt.Errorf("aTrust %s failed with code %d: %s", path, *r.Code, r.Message)
	}
	if path != "public/sendSms" {
		if r.Data.Message == "" {
			r.Data.Message = r.Message
		}
		s.nextStep = authStepFromData(r.Data)
	}
	return 0, nil
}

func encryptPKCS1v15Chunks(pub *rsa.PublicKey, plaintext []byte) ([]byte, error) {
	maxChunkSize := pub.Size() - 11
	if maxChunkSize <= 0 {
		return nil, fmt.Errorf("RSA public key is too small")
	}

	ciphertext := make([]byte, 0, ((len(plaintext)+maxChunkSize-1)/maxChunkSize)*pub.Size())
	for len(plaintext) > 0 {
		chunkSize := min(len(plaintext), maxChunkSize)
		chunk, err := rsa.EncryptPKCS1v15(rand.Reader, pub, plaintext[:chunkSize])
		if err != nil {
			return nil, err
		}
		ciphertext = append(ciphertext, chunk...)
		plaintext = plaintext[chunkSize:]
	}
	return ciphertext, nil
}

// encryptChallengeResponse encrypts a code as "<code>_<antiReplayRand>" via PKCS#1 v1.5, like the password.
func (s *Session) encryptChallengeResponse(code string) (string, error) {
	N, ok := new(big.Int).SetString(s.pubKey, 16)
	if !ok {
		return "", fmt.Errorf("invalid RSA public key modulus")
	}
	E, err := strconv.Atoi(s.pubKeyExp)
	if err != nil || E <= 0 {
		return "", fmt.Errorf("invalid RSA public key exponent %q", s.pubKeyExp)
	}
	pub := &rsa.PublicKey{N: N, E: E}
	cipherBytes, err := encryptPKCS1v15Chunks(pub, []byte(code+"_"+s.antiReplayRand))
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(cipherBytes), nil
}
