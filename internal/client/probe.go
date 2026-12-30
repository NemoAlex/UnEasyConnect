package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"

	"gopkg.in/yaml.v3"

	"uneasyconnect/internal/atrust"
	"uneasyconnect/internal/diagnostic"
	"uneasyconnect/internal/easyconnect"
	"uneasyconnect/internal/protocol"
	"uneasyconnect/internal/topsec"
)

// PrepareProbe snapshots an editable profile before network I/O starts.
// Discovery can require an SPA code, but never submits account credentials.
func (p Profile) PrepareProbe(path string) (func(context.Context) (string, error), error) {
	p.VPN.Username, p.VPN.Password = "", ""
	data, err := yaml.Marshal(p)
	if err != nil {
		return nil, err
	}
	cfg, err := parseCommandConfig(data, path, "probe", "", false)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context) (string, error) { return runProbe(ctx, cfg, p.Connection.TLS.Fingerprint) }, nil
}

func (f ProfileFile) PrepareSourceProbe(path string, confirm ConfirmSource) (func(context.Context) (string, error), error) {
	return f.PrepareGatewayProbe(path, confirm, nil)
}
func (f ProfileFile) PrepareGatewayProbe(path string, confirm ConfirmSource, ui ChallengeUI) (func(context.Context) (string, error), error) {
	if len(f.Sources) == 0 && ui == nil {
		return f.Profile.PrepareProbe(path)
	}
	f.VPN.Username, f.VPN.Password = "", ""
	data, err := marshalSources(f.Profile, f.Sources)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context) (string, error) {
		cfg, err := runtimeConfig(ctx, data, path, "probe", "", false, confirm)
		if err != nil {
			return "", err
		}
		if err := cfg.prepareSPA(ctx, ui); err != nil {
			return "", err
		}
		return runProbe(ctx, cfg, f.Connection.TLS.Fingerprint)
	}, nil
}

// ProbeCertificateError keeps the failed handshake and the resolved probe
// together. Retrying never re-reads external sources or writes a profile.
type ProbeCertificateError struct {
	Server, Fingerprint string
	Entry               CertificateEntry
	cause               error
	cfg                 Config
}

func (e *ProbeCertificateError) Error() string { return e.cause.Error() }
func (e *ProbeCertificateError) Unwrap() error { return e.cause }
func (e *ProbeCertificateError) Retry(ctx context.Context) (string, error) {
	return probeOnce(ctx, e.cfg)
}

func runProbe(ctx context.Context, cfg Config, fingerprint string) (string, error) {
	summary, err := probeOnce(ctx, cfg)
	if err == nil || ctx.Err() != nil {
		return summary, err
	}
	req := cfg.certificateRequest(err)
	if len(req.Entries) != 1 || req.Entries[0].Address != "" {
		return summary, err
	}
	if cfg.sources["connection.tls.fingerprint"].Present() {
		return "", errors.New("VPN 服务器证书验证失败，请核对并更新外部来源中的证书指纹")
	}
	entry := req.Entries[0]
	updated := appendFingerprints(fingerprint, entry.pins)
	pins, parseErr := protocol.ParseFingerprints(updated)
	if parseErr != nil || len(pins) <= len(cfg.fingerprints) {
		return "", err
	}
	cfg.fingerprints = pins
	return "", &ProbeCertificateError{Server: req.Server, Fingerprint: updated, Entry: entry, cause: err, cfg: cfg}
}

func probeOnce(ctx context.Context, cfg Config) (string, error) {
	cfg.probeSummary = true
	cfg.editorProbe = true
	ctx = diagnostic.Start(ctx, cfg.Protocol)
	var out strings.Builder
	err := connect(ctx, cfg, cfg.profilePath, &out, nil)
	if err == nil {
		err = ctx.Err()
	}
	diagnostic.Printf(ctx, "session.end result=%s", diagnostic.Result(err))
	return out.String(), err
}

func probeLabel(value string) string {
	return strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return ' '
		}
		return r
	}, value)
}

func writeProbe(out io.Writer, cfg *Config, result any) error {
	// Callback URLs can contain session state. Neither output format needs them.
	if list, ok := result.([]atrust.AuthInfo); ok && !cfg.probeSummary {
		for i := range list {
			list[i].LoginURL = ""
		}
	}
	if !cfg.probeSummary {
		return json.NewEncoder(out).Encode(result)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "VPN 服务器  %s\n", probeLabel(cfg.Server))
	if cfg.Insecure {
		b.WriteString("已关闭 VPN 服务器证书验证\n")
	}
	switch p := result.(type) {
	case easyconnect.ProbeResult:
		b.WriteString("EasyConnect · VPN 服务器公布的登录方式\n")
		methods := map[string]string{"password": "账号密码", "cert": "客户端证书", "usb_key": "USB-Key", "anonymous": "匿名", "wechat": "微信扫码", "domain_sso": "域单点登录", "dingding": "钉钉", "enterprise_wechat": "企业微信"}
		if p.Preferred != "" {
			fmt.Fprintf(&b, "首选入口  %s\n", methods[p.Preferred])
		}
		switch {
		case p.PasswordDisabled:
			b.WriteString("普通账号密码登录已禁用\n")
		case p.PasswordAuth:
			b.WriteString("支持账号密码登录\n")
		default:
			b.WriteString("未确认账号密码登录入口\n")
		}
		for _, method := range p.OtherMethods {
			fmt.Fprintf(&b, "其他入口  %s（尚未接入）\n", methods[method])
		}
		if p.Version != "" {
			fmt.Fprintf(&b, "版本  %s\n", probeLabel(p.Version))
		}
		if !p.PasswordAuth {
			break
		}
		if p.CaptchaRequired {
			b.WriteString("需要图形验证码\n")
		} else {
			b.WriteString("当前未要求图形验证码\n")
		}
	case []atrust.AuthInfo:
		b.WriteString("aTrust · VPN 服务器公布的登录方式和认证域\n")
		selected := atrust.AuthType(cfg.ATrustMethod)
		match := false
		seen := map[[2]string]bool{}
		ambiguous := false
		for _, item := range p {
			name := atrust.LoginMethodName(item.AuthType)
			if (item.AuthType == "auth/cas" || item.AuthType == "auth/httpsOauth2") && item.SubType != "" {
				name += "（" + probeLabel(item.SubType) + "）"
			}
			if err := item.ExternalLoginError(); err != nil {
				name += "（" + err.Error() + "）"
			} else {
				if atrust.IsScan(item.AuthType) {
					if item.AutomaticScan() {
						name += " · 本机扫码"
					} else {
						name += " · 手动回调"
					}
				}
				if item.AuthType == selected && (cfg.ATrustDomain == "" || item.LoginDomain == cfg.ATrustDomain) {
					match = true
					if atrust.BrowserLogin(selected) {
						key := [2]string{item.LoginDomain, item.AuthID}
						ambiguous = ambiguous || seen[key]
						seen[key] = true
					}
				}
			}
			fmt.Fprintf(&b, "%s  %s  %s\n", name, probeLabel(item.AuthName), probeLabel(item.LoginDomain))
		}
		if selected == "portal" || selected == "auth/one_key" {
			b.WriteString("需要同一 VPN 服务器的官方客户端会话，检测期间不会连接本机服务。\n")
		} else if ambiguous {
			b.WriteString("同域登录入口缺少唯一的 authId，请核对 VPN 服务器配置\n")
		} else if match {
			b.WriteString("当前登录方式和认证域匹配\n")
			if len(seen) > 1 {
				fmt.Fprintf(&b, "连接时需从 %d 个登录入口中选择一个\n", len(seen))
			}
		} else {
			b.WriteString("未找到匹配且可用的登录入口，请核对登录方式和认证域\n")
		}
	case topsec.ProbeResult:
		fmt.Fprintf(&b, "TopSAP · %s\n", probeLabel(p.Version))
		if err := p.LoginPolicyError(); err != nil {
			fmt.Fprintln(&b, err)
		} else if p.LoginMethod != "" {
			names := map[string]string{"sms": "短信登录", "qrcode": "手机 TopSAP 扫码", "oauth2": "浏览器单点登录", "cert": "文件证书", "twofactor": "证书加密码", "qywechat": "企业微信扫码", "dingtalk": "钉钉扫码"}
			fmt.Fprintf(&b, "已选择%s，可用性需在连接时确认\n", names[p.LoginMethod])
		} else {
			b.WriteString("支持账号密码登录\n")
		}
		if policy := (map[string]string{"on": "始终要求", "off": "关闭", "auto": "按需"})[p.Captcha]; policy != "" {
			fmt.Fprintf(&b, "验证码  %s\n", policy)
		}
		if p.Certificate == "on" {
			b.WriteString("VPN 服务器提供证书认证，可选择文件证书登录\n")
		}
		if p.TwoFactor == "on" {
			b.WriteString("VPN 服务器提供证书加密码登录。账号密码登录后的追加验证需连接时确认\n")
		}
		if p.OAuthSwitch == "on" {
			if p.Provider == "dingtalk" {
				b.WriteString("VPN 服务器提供钉钉扫码登录\n")
			} else {
				b.WriteString("VPN 服务器提供企业微信扫码登录\n")
			}
		}
		protocol := map[string]string{"0": "TLS", "1": "TLCP"}
		fmt.Fprintf(&b, "认证通道  %s    数据通道  %s\n", protocol[p.AuthProtocol], protocol[p.DataProtocol])
		b.WriteString("数据隧道还需 NG、SM4 和关闭压缩\n")
	}
	b.WriteString("\n仅检测公开登录信息，未验证账号或建立 VPN 隧道。\n")
	_, err := io.WriteString(out, b.String())
	return err
}
