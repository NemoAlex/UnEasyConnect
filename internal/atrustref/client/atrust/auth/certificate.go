package auth

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"uneasyconnect/internal/atrustspa"
)

type CertificateLogin struct{ Domain string }

func (CertificateLogin) AuthType() string      { return "auth/cert" }
func (m CertificateLogin) LoginDomain() string { return m.Domain }
func (m CertificateLogin) login(s *Session, _ AuthInfo) error {
	step, err := s.authenticateCertificate(m.Domain, false)
	s.nextStep = step
	return err
}

func (s *Session) authenticateCertificate(domain string, secondary bool) (authStep, error) {
	if s.certificate == nil {
		return authStep{}, errors.New("需要配置 aTrust 客户端证书和私钥")
	}
	origin, _ := url.Parse(s.baseURL)
	endpoint := *origin
	if s.certPort != "" && s.certPort != "0" {
		port, err := strconv.ParseUint(s.certPort, 10, 16)
		if err != nil || port == 0 {
			return authStep{}, errors.New("证书认证端口无效")
		}
		endpoint.Host = net.JoinHostPort(origin.Hostname(), s.certPort)
	}
	endpoint.Path = "/passport/v1/public/preCertAuth"
	endpoint.RawQuery = url.Values{"service": {s.baseURL}}.Encode()
	tr := s.client.Transport.(*http.Transport).Clone()
	defer tr.CloseIdleConnections()
	if tr.TLSClientConfig.InsecureSkipVerify && tr.TLSClientConfig.VerifyConnection == nil {
		return authStep{}, errors.New("客户端证书认证需要验证 VPN 服务器身份")
	}
	tr.TLSClientConfig.Certificates = []tls.Certificate{*s.certificate}
	if tr.DialTLSContext != nil {
		atrustspa.ConfigureHTTP(tr, origin.Hostname())
	}
	client := *s.client
	client.Transport = tr
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	req, err := http.NewRequestWithContext(s.ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return authStep{}, err
	}
	req.Header.Set("User-Agent", UserAgent)
	resp, err := s.requestWithClient(&client, req)
	if err != nil {
		return authStep{}, err
	}
	defer resp.Body.Close()
	var ticket string
	switch resp.StatusCode {
	case 302, 303:
		if u, err := resp.Location(); err == nil && sameGateway(u, s.baseHost) && len(u.Query()["ticket"]) == 1 {
			ticket = u.Query().Get("ticket")
		}
	case 200:
		var r struct {
			Code *int
			Data struct{ Ticket string }
		}
		if json.NewDecoder(io.LimitReader(resp.Body, 65536)).Decode(&r) == nil && r.Code != nil && *r.Code == 0 {
			ticket = r.Data.Ticket
		}
	}
	if ticket == "" {
		return authStep{}, errors.New("VPN 服务器未返回有效的证书认证票据")
	}
	payload := map[string]string{"ticket": ticket, "skipSecondaryAuth": "0"}
	if secondary {
		return s.requestStep("auth/secondaryCert", nil, payload)
	}
	payload["domain"] = domain
	return s.requestStep("auth/cert", nil, payload)
}
