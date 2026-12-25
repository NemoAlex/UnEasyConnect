package auth

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"

	"uneasyconnect/internal/atrustref/log"
	diag "uneasyconnect/internal/diagnostic"
	"uneasyconnect/internal/easyconnect"
)

// The desktop client reports a flat endpoint fingerprint to reportEnv.
// Gateways with endpoint-variable access policies reject tunnel requests
// with 73700002 (EndpointVarsNotFound) when only the browser layout was
// reported. See Mythologyli/zju-connect#174.
//
// Every value here is either a protocol constant or derived from the device
// ID, which the gateway already receives. No hostname, interface address or
// OS detail of this computer is read. The platform matches the Linux client
// identity used by UserAgent and the shared query parameters.
const (
	clientVersion = "2.4.10.50"
	clientOS      = "Linux"
	clientArch    = "amd64"
)

type endpointStrategyItem struct {
	Name   string `json:"name"`
	BindID string `json:"bindId"`
}

type endpointStrategyData struct {
	Env []endpointStrategyItem `json:"env"`
}

func (s *Session) endpointStrategy(timing, ticket string) (*endpointStrategyData, error) {
	params := WithSharedParams(nil)
	params.Set("timing", timing)
	params.Set("ticket", ticket)
	pathAndQuery := "/controller/v1/public/endpointStrategy?" + params.Encode()
	req, err := http.NewRequestWithContext(s.ctx, http.MethodGet, s.baseURL+pathAndQuery, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Request-Sig", sangforHMAC(s.signKey, []byte(pathAndQuery)))
	req.Header.Set("x-sdp-traceid", s.randSdpId())
	resp, err := s.request(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, &easyconnect.HTTPStatusError{Status: resp.StatusCode}
	}
	var re struct {
		Code *int                 `json:"code"`
		Data endpointStrategyData `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&re); err != nil || re.Code == nil {
		return nil, fmt.Errorf("aTrust 终端策略响应无效")
	}
	if *re.Code != 0 {
		return nil, fmt.Errorf("endpointStrategy failed with code %d", *re.Code)
	}
	return &re.Data, nil
}

// placeholderIdentity derives a stable, non-identifying hostname and private
// IPv4 address from the device ID.
func placeholderIdentity(deviceID string) (string, string) {
	b, err := hex.DecodeString(deviceID)
	if err != nil || len(b) < 4 {
		return "ubuntu", "192.168.1.100"
	}
	return "ubuntu-" + hex.EncodeToString(b[:4]),
		"192.168." + strconv.Itoa(int(b[0])) + "." + strconv.Itoa(2+int(b[1])%252)
}

func (s *Session) clientEnvFingerprint(strategy *endpointStrategyData) map[string]any {
	hostname, address := placeholderIdentity(s.deviceID)
	macs := s.macAddresses
	if macs == nil {
		macs = []string{}
	}
	env := map[string]any{
		"endpoint.device_id":             s.deviceID,
		"endpoint.mac_addresses":         macs,
		"endpoint.atrust_client.version": clientVersion,
		"endpoint.device.type":           "PC",
		"endpoint.sandboxType":           "None",
		"endpoint.os.hostname":           hostname,
		"endpoint.device_model":          "PC",
		"endpoint.client_ips":            []string{address},
		"endpoint.domain_name":           "",
		"endpoint.os.family":             clientOS,
		"endpoint.os.version":            "",
		"endpoint.os.arch":               clientArch,
		"endpoint.os.sub_os":             clientOS,
		"endpoint.device_brand":          "",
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
	return env
}

func (s *Session) reportClientEnv(ticket string, strategy *endpointStrategyData) error {
	body, err := json.Marshal(map[string]any{
		"deviceId": s.deviceID,
		"accessIp": "",
		"env":      s.clientEnvFingerprint(strategy),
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
	resp, err := s.request(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return &easyconnect.HTTPStatusError{Status: resp.StatusCode}
	}
	var re struct{ Code *int }
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&re); err != nil || re.Code == nil {
		return fmt.Errorf("aTrust 环境上报响应无效")
	}
	if *re.Code != 0 {
		return fmt.Errorf("client env report failed with code %d", *re.Code)
	}
	return nil
}

// reportEnv submits the desktop-client layout and falls back to the browser
// layout for gateways that only accept the older nested structure.
func (s *Session) reportEnv(ticket string) error {
	if ticket == "" {
		return fmt.Errorf("ticket is empty")
	}
	var strategy *endpointStrategyData
	if s.envTicket != "" {
		var err error
		strategy, err = s.endpointStrategy("pre-login", s.envTicket)
		checks := 0
		if strategy != nil {
			checks = len(strategy.Env)
		}
		diag.Printf(s.ctx, "atrust.env strategy=%s checks=%d", diag.Result(err), checks)
	}
	err := s.reportClientEnv(ticket, strategy)
	diag.Printf(s.ctx, "atrust.env format=client result=%s", diag.Result(err))
	if err == nil {
		return nil
	}
	log.Printf("Client env report failed, falling back to browser env report: %v", err)
	err = s.reportBrowserEnv(ticket)
	diag.Printf(s.ctx, "atrust.env format=browser result=%s", diag.Result(err))
	return err
}
