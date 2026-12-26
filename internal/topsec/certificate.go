package topsec

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/emmansun/gmsm/sm2"
	"github.com/emmansun/gmsm/smx509"
	"uneasyconnect/internal/easyconnect"
)

// Unlock only after probing the selected method on a verified gateway.
func (c *Client) loadCertificate(ctx context.Context) error {
	pair := c.opts.Certificate
	if pair == nil && c.opts.UnlockCert != nil {
		if c.opts.NonInteractive || c.opts.ChallengeHandler == nil {
			return errors.New("TopSAP 需要在桌面版或交互式终端中解锁客户端证书")
		}
		password, err := c.opts.ChallengeHandler(ctx, easyconnect.Challenge{Kind: "cert-password", Message: "证书密码或软件 PIN"})
		if err != nil {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if password == "" {
			return context.Canceled
		}
		pair, err = c.opts.UnlockCert(password)
		if err != nil {
			return err
		}
	}
	if pair == nil || len(pair.Certificate) == 0 {
		return errors.New("TopSAP 需要客户端证书和私钥")
	}
	switch pair.PrivateKey.(type) {
	case *rsa.PrivateKey, *sm2.PrivateKey:
	default:
		return errors.New("TopSAP 文件证书仅支持 RSA 或 SM2 私钥")
	}
	now := time.Now()
	for i, der := range pair.Certificate {
		cert, err := smx509.ParseCertificate(der)
		if err != nil || now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
			return errors.New("TopSAP 客户端证书链无效或已过期")
		}
		if i == 0 {
			pub, ok := cert.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
			if !ok || !pub.Equal(pair.PrivateKey.(crypto.Signer).Public()) {
				return errors.New("TopSAP 客户端证书和私钥不匹配")
			}
		}
	}
	c.opts.Certificate = pair
	c.opts.UnlockCert = nil
	return nil
}

// SV-CHALLENGE-KEY is opaque correlation data. It is echoed, never signed.
// The native PrePareSignData signs a protocol prefix and the literal challenge.
func certChallenge(b []byte, h http.Header) (string, string, error) {
	var reply struct {
		Challenge string `json:"SV-CHALLENGE-CERT"`
		Key       string `json:"SV-CHALLENGE-KEY"`
	}
	if len(b) > 0 && json.Valid(b) && json.Unmarshal(b, &reply) != nil {
		return "", "", errors.New("TopSAP 证书挑战格式无效")
	}
	for name, out := range map[string]*string{"SV-CHALLENGE-CERT": &reply.Challenge, "SV-CHALLENGE-KEY": &reply.Key} {
		values := h.Values(name)
		if len(values) > 1 {
			return "", "", errors.New("TopSAP 证书挑战字段重复")
		}
		if len(values) == 1 {
			v := strings.TrimSpace(values[0])
			if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
				v = v[1 : len(v)-1]
			}
			if *out != "" && v != *out {
				return "", "", errors.New("TopSAP 证书挑战字段冲突")
			}
			*out = v
		}
		if !validToken(*out) || len(*out) > 255 {
			return "", "", errors.New("TopSAP 缺少有效的证书挑战")
		}
	}
	return reply.Challenge, reply.Key, nil
}

func signCertificateChallenge(key crypto.PrivateKey, challenge string) ([]byte, error) {
	data := []byte("QAZwsx201765" + challenge)
	switch k := key.(type) {
	case *rsa.PrivateKey:
		digest := sha256.Sum256(data)
		return rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, digest[:])
	case *sm2.PrivateKey:
		return k.Sign(rand.Reader, data, sm2.DefaultSM2SignerOpts)
	default:
		return nil, errors.New("TopSAP 不支持该证书私钥类型")
	}
}

func (c *Client) loginCertificate(ctx context.Context, user, password string) error {
	base := "/vone/login/" + c.method
	initial := base
	encode := base64.StdEncoding.EncodeToString
	credentials := func() url.Values {
		v := url.Values{"HASH": {""}, "S_CODE": {c.deviceCode}}
		if c.method == "twofactor" {
			if user != "" {
				v.Set("U", encode([]byte(user)))
			}
			v.Set("P", encode([]byte(password)))
		}
		return v
	}
	if c.method == "twofactor" {
		initial += "?" + credentials().Encode()
	}
	path := initial
	var form url.Values
	var signed, submittedCode, confirmed bool
	for {
		b, h, err := c.submitLogin(ctx, path, form)
		if err != nil {
			return err
		}
		code, err := responseStatus(b, h)
		if err != nil {
			return err
		}
		cookies := (&http.Response{Header: h}).Cookies()
		ae := &AuthError{Code: code}
		switch {
		case code == 0:
			return c.acceptSession(ctx, b, cookies)
		case code == -4 && !signed:
			signed = true
			challenge, key, err := certChallenge(b, h)
			if err != nil {
				return err
			}
			pair := c.opts.Certificate
			signature, err := signCertificateChallenge(pair.PrivateKey, challenge)
			if err != nil {
				return errors.New("TopSAP 客户端证书签名失败")
			}
			form = credentials()
			if c.method == "twofactor" && user == "" {
				form.Set("Base64_P", form.Get("P"))
			}
			form.Set("SV-Client-Cert", encode(pair.Certificate[0]))
			form.Set("SV-Client-Sign", encode(signature))
			form.Set("SV-CHALLENGE-KEY", key)
			path = base + "_auth_step3"
			if confirmed {
				path += "_r"
			}
		case code == -40039 && !submittedCode:
			submittedCode = true
			state, value, err := c.promptCode(ctx, ae, b, cookies)
			if err != nil {
				return err
			}
			path = base
			if state != "" {
				form = url.Values{"radius_SMS": {value}, "radius_challenge_state": {state}}
			} else {
				form = url.Values{"SMS": {value}, "SMS_TIME": {"25"}}
			}
		case code == -40077 && !confirmed:
			if err := c.confirmRelogin(ctx, ae, base+"_r"); err != nil {
				return err
			}
			confirmed = true
			signed = false
			path = base + "_r" + strings.TrimPrefix(initial, base)
			form = nil
		default:
			return ae
		}
	}
}
