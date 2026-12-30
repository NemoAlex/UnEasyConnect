package auth

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"uneasyconnect/internal/atrustref/client/authchallenge"
	diag "uneasyconnect/internal/diagnostic"
)

// Handoff uses the official local service's explicit session exchange. No
// browser cookie access, callback forwarding or persistent session storage.
type Handoff struct{ Portal bool }

func (m Handoff) AuthType() string {
	if m.Portal {
		return "portal"
	}
	return "auth/one_key"
}
func (Handoff) LoginDomain() string { return "" }
func (m Handoff) login(s *Session, _ AuthInfo) error {
	if s.nonInteractive || s.challengeHandler == nil {
		return errors.New("复用官方会话需要手动确认")
	}
	cfg := s.client.Transport.(*http.Transport).TLSClientConfig
	if cfg.InsecureSkipVerify && cfg.VerifyConnection == nil {
		return errors.New("官方会话交接必须启用 VPN 服务器证书验证")
	}
	ch := authchallenge.ExternalLoginChallenge{Kind: "one_key", LoginURL: s.baseURL + "/portal/"}
	if m.Portal {
		ch.Kind = "portal"
	}
	answer, err := s.challengeHandler.HandleExternalLogin(ch)
	if err != nil {
		return err
	}
	if strings.TrimSpace(answer.CallbackURL) != "确认" {
		return errors.New("已取消官方会话交接")
	}
	if m.Portal {
		if _, _, err := s.authConfig(false, true); err != nil {
			return err
		}
	}
	// Fixed, authenticated loopback destination. Never inherit gateway proxies,
	// insecure TLS options, custom dialers or redirects.
	tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp4", "127.0.0.1:54631")
	}}
	defer tr.CloseIdleConnections()
	return s.handoff(&http.Client{Transport: tr, Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }})
}

func (s *Session) handoff(local *http.Client) error {
	if s.verifyCode == "" || s.pubKey == "" {
		return errors.New("VPN 服务器未提供本次客户端验证参数")
	}
	b, _ := json.Marshal(map[string]string{"verifyCode": s.verifyCode, "pubKey": s.pubKey})
	req, err := http.NewRequestWithContext(s.ctx, http.MethodPost, "https://localhost.sangfor.com.cn:54631/v1/service/init", bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", s.baseURL)
	resp, err := diag.Do(s.ctx, local, req)
	if err != nil {
		return errors.New("无法验证本机 aTrust 服务，请确认官方客户端已启动并登录")
	}
	defer resp.Body.Close()
	var r struct {
		Code *int
		Data struct{ Addr, SIDTicket string }
	}
	if resp.StatusCode != 200 || json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&r) != nil || r.Code == nil || *r.Code != 0 || r.Data.SIDTicket == "" {
		return errors.New("官方服务未授权会话交接")
	}
	origin := r.Data.Addr
	if !strings.Contains(origin, "://") {
		origin = "https://" + origin
	}
	u, err := url.Parse(origin)
	if err != nil || !sameGateway(u, s.baseHost) || u.RawQuery != "" || u.Path != "" && u.Path != "/" {
		return errors.New("官方客户端连接的 VPN 服务器与当前配置不一致")
	}
	var result stepResponse
	if err := s.passportJSON("public/sessionIdExchange", nil, map[string]string{"sidTicket": r.Data.SIDTicket}, &result); err != nil {
		return err
	}
	if result.Code == nil || *result.Code != 0 {
		return errors.New("VPN 服务器未接受本次会话交接")
	}
	s.nextStep = authStepFromData(result.Data)
	online, _, err := s.authConfig(true, false)
	if err != nil {
		return err
	}
	if online != 1 && s.nextStep.Service == "" {
		return ErrSessionInvalid
	}
	return nil
}
