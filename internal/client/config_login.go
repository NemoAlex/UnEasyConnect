package client

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"uneasyconnect/internal/atrust"
	"uneasyconnect/internal/easyconnect"
	"uneasyconnect/internal/protocol"
)

func (c *profileValidator) applyTopsec(raw Profile, diagnostic string, hasUser, hasPassword bool) error {
	if raw.VPN.Topsec != nil {
		if c.known("vpn.protocol") && c.Protocol != "topsec" {
			return errors.New("vpn.topsec requires protocol topsec")
		}
		c.TopsecDeviceID = raw.VPN.Topsec.DeviceID
		t := raw.VPN.Topsec
		switch t.LoginMethod {
		case "", "password":
		case "sms", "cert", "twofactor", "qrcode", "oauth2", "qywechat", "dingtalk":
			c.TopsecMethod = t.LoginMethod
			if c.TOTPSecret != "" || c.otpProvider() != nil {
				return errors.New("TopSAP 仅账号密码登录支持 TOTP 配置")
			}
			if hasPassword && t.LoginMethod != "twofactor" || hasUser && t.LoginMethod != "twofactor" && t.LoginMethod != "sms" {
				return errors.New("请清空当前 TopSAP 登录方式不使用的用户名或密码")
			}
		default:
			return errors.New("vpn.topsec.login_method 仅支持 password、sms、cert、twofactor、qrcode、oauth2、qywechat 或 dingtalk")
		}
		if t.UsesCertificate() {
			if diagnostic != "probe" {
				c.ClientCert, c.ClientKey = t.Certificate.Cert, t.Certificate.Key
				if c.ClientCert == "" && c.known("vpn.topsec.client_certificate.cert") {
					return errors.New("请配置 vpn.topsec.client_certificate")
				}
			}
		} else if c.known("vpn.topsec.login_method") && (t.Certificate.Cert != "" || t.Certificate.Key != "") {
			return errors.New("vpn.topsec.client_certificate 需要选择 cert 或 twofactor 登录")
		}
		if c.TopsecDeviceID != "" {
			if _, err := validateDeviceID(c.TopsecDeviceID); err != nil {
				return errors.New("vpn.topsec.device_id 必须是 32 位十六进制字符串")
			}
		}
	}
	return nil
}

func (c *profileValidator) applyATrust(raw Profile, diagnostic string, hasUser, hasPassword bool) error {
	if raw.VPN.ATrust != nil {
		if c.known("vpn.protocol") && c.Protocol != "atrust" {
			return errors.New("vpn.atrust requires protocol atrust")
		}
		if entries := raw.VPN.ATrust.TunnelFingerprints; len(entries) > 0 {
			c.tunnelPins = make(map[string]protocol.Fingerprints, len(entries))
			for addr, value := range entries {
				host, port, err := net.SplitHostPort(addr)
				number, e := strconv.ParseUint(port, 10, 16)
				if err != nil || host == "" || e != nil || number == 0 || strings.ContainsAny(host, " /\\\r\n\t") {
					return fmt.Errorf("无效的 aTrust 隧道地址 %q", addr)
				}
				if !c.known("vpn.atrust.tunnel_fingerprints." + addr) {
					continue
				}
				pins, err := protocol.ParseFingerprints(value)
				if err != nil || len(pins) == 0 {
					return fmt.Errorf("请核对 aTrust 隧道 %s 的 SHA-256 指纹", addr)
				}
				c.tunnelPins[addr] = pins
			}
		}
		switch raw.VPN.ATrust.CaptchaType {
		case "", "auto", "text", "click":
			c.ATrustCaptcha = raw.VPN.ATrust.CaptchaType
		default:
			return errors.New("vpn.atrust.captcha_type must be auto, text or click")
		}
		switch raw.VPN.ATrust.LoginMethod {
		case "", "password":
		case "sms":
			c.ATrustMethod = "sms"
			if hasPassword {
				return errors.New("aTrust 手机号登录请留空 vpn.password")
			}
			if c.Username != "" {
				if _, err := atrust.SMSPhone(c.Username); err != nil {
					return err
				}
			}
		case "one_key", "portal", "dingtalk", "govDingtalk", "feishu", "qywechat", "cas", "https_oauth2", "oauth2", "qrcode", "cert":
			c.ATrustMethod = raw.VPN.ATrust.LoginMethod
			if hasUser || hasPassword {
				return errors.New("该 aTrust 登录方式请留空 vpn.username 和 vpn.password")
			}
		default:
			return errors.New("vpn.atrust.login_method must be password, sms, cas, https_oauth2, oauth2, qrcode, cert, dingtalk, govDingtalk, feishu, qywechat, portal or one_key")
		}
		c.ClientCert, c.ClientKey = raw.VPN.ATrust.Certificate.Cert, raw.VPN.ATrust.Certificate.Key
		if diagnostic != "probe" && c.ATrustMethod == "cert" && c.ClientCert == "" && c.known("vpn.atrust.client_certificate.cert") {
			return errors.New("请配置 vpn.atrust.client_certificate")
		}
		c.ATrustDomain = raw.VPN.ATrust.AuthDomain
		if raw.VPN.ATrust.SPAEnabled {
			c.spaCode = strings.TrimSpace(raw.VPN.ATrust.SPACode)
		}
		if (c.ATrustMethod == "portal" || c.ATrustMethod == "one_key") && c.ATrustDomain != "" {
			return errors.New("官方会话交接沿用官方客户端的认证域，请清空 auth_domain")
		}
		c.ATrustDeviceID = raw.VPN.ATrust.DeviceID
		if c.ATrustDeviceID != "" {
			if _, err := validateDeviceID(c.ATrustDeviceID); err != nil {
				return errors.New("vpn.atrust.device_id 必须是 32 位十六进制字符串")
			}
		}
	}
	return nil
}

func (c *profileValidator) applyEasyConnect(raw Profile, diagnostic string, hasUser, hasPassword bool) error {
	if raw.VPN.EasyConnect != nil {
		if c.known("vpn.protocol") && c.Protocol != "easyconnect" {
			return errors.New("vpn.easyconnect requires protocol easyconnect")
		}
		if legacy := strings.TrimSpace(raw.VPN.EasyConnect.TOTPSecret); legacy != "" {
			secret, err := parseTOTPSecret(legacy)
			if err != nil {
				return err
			}
			if c.TOTPSecret != "" && c.TOTPSecret != secret {
				return errors.New("conflicting vpn.totp_secret and vpn.easyconnect.totp_secret")
			}
			c.TOTPSecret = secret
		}
		c.ClientCert = raw.VPN.EasyConnect.Certificate.Cert
		c.ClientKey = raw.VPN.EasyConnect.Certificate.Key
		switch raw.VPN.EasyConnect.LoginMethod {
		case "", "password":
		case "cert":
			c.CertLogin = true
			if hasUser || hasPassword {
				return errors.New("EasyConnect 证书登录请留空 vpn.username 和 vpn.password")
			}
			if diagnostic != "probe" && c.ClientCert == "" && c.known("vpn.easyconnect.client_certificate.cert") {
				return errors.New("请配置 vpn.easyconnect.client_certificate")
			}
		default:
			return errors.New("vpn.easyconnect.login_method must be password or cert")
		}
		if fields := raw.VPN.EasyConnect.HID; fields != nil {
			// Gateway discovery deliberately skips external HID sources.
			if !c.known("vpn.easyconnect.hid.id") || diagnostic == "probe" && c.sources["vpn.easyconnect.hid.id"].Present() {
				_, _, err := easyconnect.ParseHIDMetadata(fields.MAC, fields.HostName)
				return err
			}
			hid, err := easyconnect.ParseManualHID(fields.ID, fields.MAC, fields.HostName)
			if err != nil {
				return err
			}
			c.EasyConnectHID = hid
		}
	}
	return nil
}

func (c *Config) validateCredentials(hasUser, hasPassword bool) error {
	if c.ATrustMethod == "sms" && !hasUser {
		return errors.New("请在 vpn.username 填写手机号")
	}
	if c.TopsecMethod == "sms" && !hasUser {
		return errors.New("TopSAP 短信登录请在 vpn.username 填写用户名或手机号")
	}
	if c.TopsecMethod == "twofactor" && !hasPassword {
		return errors.New("TopSAP 证书加密码登录需要 vpn.password")
	}
	if c.TopsecMethod == "" && c.ATrustMethod == "" && !c.CertLogin && (!hasUser || !hasPassword) {
		return errors.New("vpn.username and vpn.password required")
	}

	return nil
}
