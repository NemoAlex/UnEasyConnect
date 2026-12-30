package easyconnect

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// HIDRegistrationStatus ends login without requiring an immediate user action.
type HIDRegistrationStatus string

func (s HIDRegistrationStatus) Error() string { return string(s) }

// A completed password or MFA step can still lead to terminal device errors.
// Use local messages only: gateway text may contain device or session data.
func deviceAuthError(fields map[string]string) error {
	switch fields["ErrorCode"] {
	case "20013":
		return errors.New("EasyConnect 硬件特征码验证失败，请联系管理员确认设备绑定状态")
	case "20046":
		return errors.New("EasyConnect 硬件特征码验证失败，设备可能尚未登记或待审批，请联系管理员确认设备绑定状态")
	case "20056":
		return errors.New("VPN 服务器不支持当前客户端的硬件特征码认证（HID）")
	case "20200":
		return HIDRegistrationStatus("EasyConnect 设备硬件特征码已提交，请等待管理员审批")
	case "20201":
		return errors.New("EasyConnect 设备硬件特征码提交失败，请联系管理员")
	case "20202":
		return HIDRegistrationStatus("EasyConnect 设备登记申请正在等待审批，请勿重复提交")
	case "20203":
		return HIDRegistrationStatus("EasyConnect 已有该设备的审批记录，请联系管理员确认绑定状态")
	case "20204":
		return errors.New("EasyConnect 设备登记申请超时，请重试")
	case "20205":
		return errors.New("EasyConnect 绑定设备数量已达上限，请联系管理员")
	case "20206":
		return errors.New("EasyConnect VPN 服务器繁忙，无法提交硬件特征码，请稍后重试")
	case "20207":
		return errors.New("EasyConnect 用户组绑定设备数量已达上限，请联系管理员")
	case "20208":
		return errors.New("EasyConnect 系统绑定设备数量已达上限，请联系管理员")
	case "20209":
		return HIDRegistrationStatus("EasyConnect 设备硬件特征码已自动登记成功，请重新登录")
	case "20210":
		return errors.New("EasyConnect 硬件特征码参数无效")
	case "20233":
		return errors.New("VPN 服务器要求硬件特征码认证（HID），请联系管理员确认设备状态")
	}
	service := fields["NextService"]
	switch service {
	case "hid/hard_signature":
		return errors.New("VPN 服务器要求登记此设备，请确认设备绑定状态或重新连接")
	case "hid/contact_admin":
		return errors.New("请联系管理员确认 EasyConnect 设备审批状态")
	case "hid/code_failed":
		return errors.New("EasyConnect 设备验证失败，请联系管理员")
	}
	if strings.HasPrefix(service, "hid/") {
		return errors.New("EasyConnect 设备认证尚未完成，请联系管理员")
	}
	return nil
}

func hasNextAuth(fields map[string]string) bool {
	return radiusChallenge(fields) || (fields["NextAuth"] != "" && fields["NextAuth"] != "-1") || strings.HasPrefix(fields["NextService"], "auth/")
}

// An explicit status takes precedence over translated or stale page text.
// A next-action reply cannot finish authentication on its own.
func authStepSucceeded(f map[string]string, legacy bool) bool {
	if strings.HasPrefix(f["NextService"], "totp/") {
		return false
	}
	if f["ErrorCode"] == "20029" {
		return true
	}
	next := hasNextAuth(f)
	switch f["ErrorCode"] {
	case "", "1", "20021":
	case "2":
		if !next {
			return false
		}
	default:
		return false
	}
	switch f["Result"] {
	case "1":
		return true
	case "2":
		return next
	case "0":
		return f["ErrorCode"] == "1" && (next || requiresPasswordChange(f))
	case "":
		return f["ErrorCode"] != "" || next || legacy
	default:
		return false
	}
}

func requiresPasswordChange(f map[string]string) bool {
	code, err := strconv.Atoi(f["pwpErrorCode"])
	return err == nil && code > 0 && code != 4 && f["ErrorCode"] == "1"
}

func (c *Client) answer(ctx context.Context, ch Challenge) (string, error) {
	if c.challenge == nil {
		return "", errors.New("VPN server requires " + ch.Kind + " authentication; no challenge handler configured")
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	code, err := c.challenge(ctx, ch)
	if err != nil {
		return "", err
	}
	code = strings.TrimSpace(code)
	if code == "" {
		return "", errors.New("empty authentication code")
	}
	return code, nil
}

func (c *Client) additionalAuth(ctx context.Context, fields map[string]string, verifyOnly bool) (map[string]string, error) {
	var hidSubmitted, certSubmitted, tokenSubmitted bool
	var sms smsResends
	for step := 0; step < 4; step++ {
		next, service := fields["NextAuth"], fields["NextService"]
		if verifyOnly && (step != 0 || (next != "" && next != "4" && next != "-1") || (service != "" && service != "auth/hid")) {
			return nil, errors.New("EasyConnect 重新登录需要额外验证，请手动连接")
		}
		var submitted atomic.Bool
		stepCtx := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{WroteHeaders: func() { submitted.Store(true) }})
		var body []byte
		var stage hidStage
		var err error
		switch {
		case radiusChallenge(fields):
			body, err = c.authenticateRadius(stepCtx, fields)
		case next == "2" || service == "auth/sms":
			body, err = c.authenticateSMS(stepCtx, fields, &sms)
		case next == "4" || service == "auth/hid":
			if hidSubmitted {
				return nil, errors.New("EasyConnect 设备登记后 VPN 服务器仍要求硬件特征码认证")
			}
			body, stage, err = c.authenticateHID(ctx, !verifyOnly && !c.nonInteractive)
			hidSubmitted = stage == hidEnrollment
		case next == "7" || service == "auth/token":
			if tokenSubmitted {
				return nil, errors.New("EasyConnect VPN 服务器再次要求动态口令，请手动重新连接")
			}
			tokenSubmitted = true
			body, err = c.authenticateToken(stepCtx, fields)
		case next == "0" || service == "auth/logincert":
			if certSubmitted {
				return nil, errors.New("EasyConnect VPN 服务器重复要求证书认证，请检查证书及登录方式")
			}
			certSubmitted = true
			body, err = c.authenticateCertificate(stepCtx)
		default:
			return nil, errors.New("EasyConnect VPN 服务器要求当前客户端尚未支持的追加认证")
		}
		if err != nil {
			// A dropped reply can hide a consumed code or a completed rebind.
			// Never let unattended reconnect replay this authentication.
			var transportErr net.Error
			var statusErr *HTTPStatusError
			if submitted.Load() && (errors.As(err, &transportErr) || errors.As(err, &statusErr) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)) {
				return nil, fmt.Errorf("%w: %w", ErrLoginUnconfirmed, err)
			}
			return nil, err
		}
		parsed, parseErr := parseXML(body)
		if parseErr == nil {
			if err := loginPolicyError(parsed["ErrorCode"]); err != nil {
				return nil, err
			}
			if err := radiusError(parsed); err != nil {
				return nil, err
			}
			if err := deviceAuthError(parsed); err != nil {
				return nil, err
			}
			if err := c.updateAuthSession(parsed); err != nil {
				return nil, err
			}
		}
		text := string(body)
		success := false
		validReply := parseErr == nil || !strings.Contains(text, "<")
		switch {
		case radiusChallenge(fields):
			success = parseErr == nil && authStepSucceeded(parsed, false)
		case next == "2" || service == "auth/sms":
			success = validReply && authStepSucceeded(parsed, strings.Contains(text, "Auth sms suc") || strings.Contains(text, "欢迎访问"))
		case next == "4" || service == "auth/hid":
			success = parseErr == nil && hidStepSucceeded(stage, parsed)
		case next == "7" || service == "auth/token":
			success = validReply && authStepSucceeded(parsed, strings.Contains(text, "Totp auth succ"))
		case next == "0" || service == "auth/logincert":
			success = validReply && authStepSucceeded(parsed, strings.Contains(text, "Auth cert suc") || strings.Contains(text, "Login successfully"))
		}
		if !success {
			if radiusChallenge(fields) {
				return nil, errors.New("EasyConnect RADIUS 挑战验证未通过")
			}
			if next == "4" || service == "auth/hid" {
				return nil, hidDiagnostic(stage, parsed, parseErr)
			}
			switch {
			case next == "2" || service == "auth/sms":
				return nil, errors.New("EasyConnect 短信验证未通过，请检查验证码是否正确、是否已过期")
			case next == "7" || service == "auth/token":
				return nil, errors.New("EasyConnect 动态口令验证未通过，请检查口令、TOTP 密钥和系统时间")
			case next == "0" || service == "auth/logincert":
				return nil, errors.New("EasyConnect 客户端证书验证未通过，请检查证书有效期和账号绑定")
			}
			return nil, errors.New("EasyConnect 追加认证未通过")
		}
		fields = parsed
		if hasNextAuth(fields) {
			continue
		}
		if stage == hidEnrollment && fields["Result"] == "9" {
			c.enrolledAt = time.Now()
		}
		return fields, nil
	}
	return nil, errors.New("EasyConnect 追加认证步骤超过上限，请检查 VPN 服务器认证策略")
}

// Restrict client identity to the certificate transaction. A gateway may
// request an optional certificate during other TLS handshakes as well.
func (c *Client) authenticateCertificate(ctx context.Context) ([]byte, error) {
	cert := c.certificate
	if cert == nil && c.unlockCert != nil {
		if c.nonInteractive || c.challenge == nil {
			return nil, errors.New("EasyConnect 需要解锁 P12/PFX 证书，请手动连接")
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		// Whitespace can be part of the password, unlike OTP input.
		password, err := c.challenge(ctx, Challenge{Kind: "cert-password"})
		if err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if password == "" {
			return nil, errors.New("未输入 P12/PFX 证书密码")
		}
		cert, err = c.unlockCert(password)
		if err != nil {
			return nil, err
		}
	}
	if cert == nil {
		return nil, errors.New("EasyConnect 要求客户端证书，请配置 vpn.easyconnect.client_certificate")
	}
	tr := c.http.Transport.(*http.Transport).Clone()
	tr.TLSClientConfig = c.tls.Clone()
	tr.TLSClientConfig.Certificates = []tls.Certificate{*cert}
	tr.TLSClientConfig.Renegotiation = tls.RenegotiateOnceAsClient
	defer tr.CloseIdleConnections()
	client := *c.http
	client.Transport = tr
	return c.requestUsing(ctx, &client, http.MethodPost, "/por/login_cert.csp?anti_replay=1&encrypt=1&type=cs", nil)
}
