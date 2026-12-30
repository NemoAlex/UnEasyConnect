package auth

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"

	diag "uneasyconnect/internal/diagnostic"
	"uneasyconnect/internal/protocol"
)

// The desktop client reports a flat endpoint fingerprint to reportEnv.
// Gateways with endpoint-variable access policies reject tunnel requests
// with 73700002 (EndpointVarsNotFound) when only the browser layout was
// reported. See Mythologyli/zju-connect#174.
const clientVersion = "2.4.10.50"

type endpointStrategyItem struct {
	Name   string `json:"name"`
	BindID string `json:"bindId"`
}

type endpointStrategyData struct {
	Env []endpointStrategyItem `json:"env"`
}

// strategyRejectedError reports a gateway business-code rejection of the
// endpointStrategy request, as opposed to a transport or HTTP failure.
type strategyRejectedError struct {
	Code    int
	Message string
}

func (e *strategyRejectedError) Error() string {
	return fmt.Sprintf("aTrust 终端策略查询失败（VPN 服务器错误码 %d，message=%q）", e.Code, e.Message)
}

// Both requests carry a ticket. Never follow a redirect or expose the query
// in a transport error. Reconnect logic still needs the method and cause.
func (s *Session) envRequest(req *http.Request) (*http.Response, error) {
	client := *s.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := s.requestWithClient(&client, req)
	var ue *url.Error
	if errors.As(err, &ue) {
		return nil, &url.Error{Op: ue.Op, URL: req.URL.Path, Err: ue.Err}
	}
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, &protocol.HTTPStatusError{Status: resp.StatusCode}
	}
	return resp, nil
}

func envRequestError(stage string, err error) error {
	var status *protocol.HTTPStatusError
	if errors.As(err, &status) && (status.Status == http.StatusNotFound || status.Status == http.StatusMethodNotAllowed) {
		return fmt.Errorf("aTrust %s失败（%w），请使用官方客户端或联系管理员确认接入方式", stage, err)
	}
	return fmt.Errorf("aTrust %s失败（%w）", stage, err)
}

func (s *Session) endpointStrategy(timing, ticket string) (*endpointStrategyData, error) {
	params := WithSharedParams(nil)
	params.Set("timing", timing)
	params.Set("ticket", ticket)
	pathAndQuery := "/controller/v1/public/endpointStrategy?" + params.Encode()
	req, err := http.NewRequestWithContext(s.ctx, http.MethodGet, s.baseURL+pathAndQuery, nil)
	if err != nil {
		return nil, fmt.Errorf("aTrust 终端策略请求地址无效")
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Request-Sig", sangforHMAC(s.signKey, []byte(pathAndQuery)))
	req.Header.Set("x-sdp-traceid", s.randSdpId())
	resp, err := s.envRequest(req)
	if err != nil {
		return nil, envRequestError("终端策略查询", err)
	}
	defer resp.Body.Close()
	var re struct {
		Code    *int                 `json:"code"`
		Message string               `json:"message"`
		Msg     string               `json:"msg"`
		Data    endpointStrategyData `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&re); err != nil || re.Code == nil {
		return nil, fmt.Errorf("aTrust 终端策略响应无效")
	}
	if *re.Code != 0 {
		reason := re.Message
		if reason == "" {
			reason = re.Msg
		}
		return nil, &strategyRejectedError{Code: *re.Code, Message: reason}
	}
	return &re.Data, nil
}

func (s *Session) clientEnvFingerprint(strategy *endpointStrategyData, facts endpointFacts) map[string]any {
	env := map[string]any{
		"endpoint.device_id":             s.deviceID,
		"endpoint.atrust_client.version": clientVersion,
		"endpoint.sandboxType":           "None",
		"endpoint.domain_name":           "",
		"endpoint.edr_agentid":           "",

		"endpoint.security.is_firewall_enabled":  false,
		"endpoint.security.is_antivirus_enabled": false,
		"endpoint.security.is_domain":            false,
		"endpoint.antivirus.is_latest":           false,

		"endpoint.uem_client.version":                                              clientVersion,
		"endpoint.uem_client.secure_events":                                        []any{},
		"endpoint.uem_client.application.skip_check_sandbox_web_resource":          false,
		"endpoint.uem_client.application.skip_check_platform_sandbox_web_resource": false,
		"endpoint.uem_client.application.skip_check_virtualnet_web_resource":       false,
	}
	if strategy != nil {
		for _, item := range strategy.Env {
			if item.Name == "" {
				continue
			}
			key := item.Name
			if item.BindID != "" {
				key += "." + item.BindID
			}
			if _, exists := env[key]; !exists {
				env[key] = false
			}
		}
	}
	facts.apply(env)
	return env
}

func (s *Session) reportClientEnv(ticket string, strategy *endpointStrategyData) error {
	body, err := json.Marshal(map[string]any{
		"deviceId": s.deviceID,
		"accessIp": "",
		"env":      s.clientEnvFingerprint(strategy, collectEndpointFacts(s.gatewayLocal.Load())),
		"failure":  []string{},
		"ticket":   ticket,
		"timing":   "pre-login",
	})
	if err != nil {
		return err
	}
	pathAndQuery := "/controller/v1/public/reportEnv?" + WithSharedParams(nil).Encode()
	req, err := http.NewRequestWithContext(s.ctx, http.MethodPost, s.baseURL+pathAndQuery, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Request-Sig", sangforHMAC(s.signKey, append([]byte(pathAndQuery), body...)))
	req.Header.Set("x-sdp-traceid", s.randSdpId())
	resp, err := s.envRequest(req)
	if err != nil {
		return envRequestError("环境上报", err)
	}
	defer resp.Body.Close()
	var re struct{ Code *int }
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&re); err != nil || re.Code == nil {
		return fmt.Errorf("aTrust 环境上报响应无效")
	}
	if *re.Code != 0 {
		return fmt.Errorf("aTrust 环境上报失败（VPN 服务器错误码 %d）", *re.Code)
	}
	return nil
}

func (s *Session) logEndpointStrategy(strategy *endpointStrategyData) {
	// The list describes checks, not permission to switch to web login.
	state := "present"
	if strategy.Env == nil {
		state = "unspecified"
	} else if len(strategy.Env) == 0 {
		state = "empty"
	}
	diag.Printf(s.ctx, "atrust.env strategy=ok checks=%d env=%s", len(strategy.Env), state)
}

// prepareClientEnv mirrors the official desktop client: fetch the endpoint
// strategy and report the client environment with the anti-MITM ticket from
// authConfig before credentials are submitted. That ticket becomes invalid
// once password authentication succeeds. It reports whether authConfig should
// be refreshed before submitting credentials.
func (s *Session) prepareClientEnv() bool {
	s.envPrepared = false
	if s.envTicket == "" {
		return false
	}
	s.envPrepared = true
	strategy, err := s.endpointStrategy("pre-login", s.envTicket)
	if err != nil {
		diag.Printf(s.ctx, "atrust.env strategy=%s", diag.Result(err))
		return false
	}
	s.envStrategy = strategy
	s.logEndpointStrategy(strategy)
	err = s.reportClientEnv(s.envTicket, strategy)
	diag.Printf(s.ctx, "atrust.env prelogin=client result=%s", diag.Result(err))
	return true
}

func (s *Session) reportEnv(ticket string) error {
	if ticket == "" {
		return fmt.Errorf("ticket is empty")
	}
	strategy := s.envStrategy
	if !s.envPrepared && s.envTicket != "" {
		var err error
		strategy, err = s.endpointStrategy("pre-login", s.envTicket)
		if err != nil {
			diag.Printf(s.ctx, "atrust.env strategy=%s", diag.Result(err))
			return err
		}
		s.envStrategy = strategy
		s.logEndpointStrategy(strategy)
	}
	err := s.reportClientEnv(ticket, strategy)
	diag.Printf(s.ctx, "atrust.env format=client result=%s", diag.Result(err))
	return err
}
