package auth

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"uneasyconnect/internal/atrustref/client/authchallenge"
	"uneasyconnect/internal/atrustref/log"
	diag "uneasyconnect/internal/diagnostic"
	"uneasyconnect/internal/easyconnect"
)

func (s *Session) ServerVersionInfo() ([]byte, error) {
	return s.serverVersionInfo(s.ctx)
}
func (s *Session) serverVersionInfo(ctx context.Context) ([]byte, error) {
	log.Println("Perform GET /public/manifest")

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.baseURL+"/public/manifest", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", UserAgent)

	resp, err := s.request(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("aTrust server manifest returned HTTP status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if _, err := ParseServerVersionInfo(body); err != nil {
		return nil, err
	}
	log.DebugPrintf("Received server manifest (%d bytes)", len(body))
	return body, nil
}

const authConfigPath = "/passport/v1/public/authConfig"

func (s *Session) authConfig(mod, needTicket bool) (int, []AuthInfo, error) {
	return s.authConfigContext(context.Background(), mod, needTicket, false)
}

func (s *Session) authConfigContext(ctx context.Context, mod, needTicket, refresh bool) (int, []AuthInfo, error) {
	log.Println("Perform GET /passport/v1/public/authConfig")

	params := WithSharedParams(nil)
	if mod {
		params.Set("mod", "1")
	}
	if needTicket {
		params.Set("needTicket", "1")
	} else if refresh {
		params.Set("needTicket", "0")
	}

	u := s.baseURL + authConfigPath
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u+"?"+params.Encode(), nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("x-csrf-token", s.csrfToken)
	req.Header.Set("x-sdp-rid", s.rid)
	req.Header.Set("x-sdp-traceid", s.randSdpId())

	resp, err := s.request(req)
	if err != nil {
		return 0, nil, err
	}

	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(resp.Body)
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return 0, nil, fmt.Errorf("%w: authConfig HTTP %d", ErrSessionInvalid, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return 0, nil, fmt.Errorf("aTrust authConfig: %w", &easyconnect.HTTPStatusError{Status: resp.StatusCode})
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, nil, err
	}

	var re struct {
		Code *int `json:"code"`
		Data struct {
			ClientVerifyCode string
			CertPort         json.RawMessage `json:"certPort"`
			providerConfigs
			AuthServerInfoList []AuthInfo `json:"authServerInfoList"`
			IsLogin            *int       `json:"isLogin"`
			CSRF               string     `json:"csrfToken"`
			Security           struct {
				CSRF string `json:"csrfToken"`
			} `json:"security"`
			AntiReplayRand string `json:"antiReplayRand"`
			gatewayPolicyFields
		} `json:"data"`
	}
	err = json.Unmarshal(body, &re)
	if err != nil {
		return 0, nil, err
	}
	if re.Code != nil {
		diag.Printf(s.ctx, "atrust.config code=%d methods=%d refresh=%t", *re.Code, len(re.Data.AuthServerInfoList), refresh)
	}
	if re.Code != nil && *re.Code != 0 {
		if *re.Code == 10000004 || *re.Code == 75500002 {
			return 0, nil, fmt.Errorf("%w: authConfig code %d", ErrSessionInvalid, *re.Code)
		}
		return 0, nil, fmt.Errorf("authConfig failed with code %d", *re.Code)
	}
	if refresh && (re.Code == nil || re.Data.IsLogin == nil) {
		return 0, nil, fmt.Errorf("authConfig response missing code or isLogin")
	}
	if refresh && *re.Data.IsLogin != 1 {
		return 0, nil, ErrSessionInvalid
	}
	if s.spaEnabled && re.Code != nil && len(re.Data.UDPSPA) != 0 {
		leaf, origin := s.spaResponsePeer(resp, http.MethodGet, authConfigPath)
		s.inspectSPAPolicy("authConfig", refresh, leaf, origin, re.Data.gatewayPolicyFields)
	}
	responseCSRFToken := re.Data.CSRF
	if responseCSRFToken == "" {
		responseCSRFToken = re.Data.Security.CSRF
	}
	verified := false
	if len(re.Data.AntiMITM.raw) != 0 {
		if err := s.checkAntiMITMAuthConfig(ctx, resp, re.Data.AntiMITM, responseCSRFToken); err != nil {
			// Never pair a new SID with a stale key after a failed rotation.
			if s.tunnelKey != "" {
				s.tunnelKey = ""
				return 0, nil, fmt.Errorf("%w: aTrust signing context verification failed", ErrSessionInvalid)
			}
			// Official desktop and Android clients report this through their
			// event/UI layer, but their authentication callers continue.
			diag.Printf(s.ctx, "atrust.gateway_check result=%s action=continue", diag.Result(err))
		} else {
			verified = true
		}
	}
	if err := ctx.Err(); err != nil {
		return 0, nil, err
	}

	s.csrfToken = responseCSRFToken
	s.verifyCode = re.Data.ClientVerifyCode
	s.certPort = ""
	if len(re.Data.CertPort) != 0 && string(re.Data.CertPort) != "null" {
		if json.Unmarshal(re.Data.CertPort, &s.certPort) != nil {
			s.certPort = string(re.Data.CertPort)
		}
	}
	s.pubKey = re.Data.PubKey
	s.pubKeyExp = re.Data.PubKeyExp
	s.antiReplayRand = re.Data.AntiReplayRand
	s.signKey = sangforSignatureKey(re.Data.AntiMITM)
	if verified {
		s.tunnelKey = hex.EncodeToString(s.signKey)
	}
	// The anti-MITM ticket authorizes the endpoint strategy request.
	if re.Data.AntiMITM.Ticket != "" {
		s.envTicket = re.Data.AntiMITM.Ticket
	}

	isLogin := 0
	if re.Data.IsLogin != nil {
		isLogin = *re.Data.IsLogin
	}
	for i := range re.Data.AuthServerInfoList {
		info := &re.Data.AuthServerInfoList[i]
		info.prepareProvider(s.baseHost, re.Data.providerConfigs)
		if info.scan != nil && needTicket {
			result := info.providerProblem
			if result == "" {
				result = "ok"
			}
			diag.Printf(s.ctx, "atrust.%s index=%d source=%s result=%s sdk=%t mode=%s", strings.TrimPrefix(info.AuthType, "auth/"), i, info.providerSource, result, info.scan.Automatic(), info.scan.Mode)
		}
	}
	return isLogin, re.Data.AuthServerInfoList, nil
}

func (s *Session) checkAntiMITMAuthConfig(ctx context.Context, resp *http.Response, data antiMITMAttackData, csrfToken string) error {
	if err := verifySangforChallenge(data); err != nil {
		return err
	}
	if err := verifySangforMITMSignature(data); err != nil {
		return err
	}
	if data.Enable != 1 {
		return nil
	}
	if resp.TLS == nil {
		return fmt.Errorf("aTrust anti-MITM verification failed: response was not received over TLS")
	}
	if err := verifySangforCertificateIdentity(resp.TLS.PeerCertificates, data); err != nil {
		return err
	}
	if data.AntiMITMRequest {
		return nil
	}
	return s.performAntiMITMRequestContext(ctx, data, csrfToken)
}

func (s *Session) performAntiMITMRequest(data antiMITMAttackData, csrfToken string) error {
	return s.performAntiMITMRequestContext(context.Background(), data, csrfToken)
}

func (s *Session) performAntiMITMRequestContext(ctx context.Context, data antiMITMAttackData, csrfToken string) error {
	nonce, err := sangforNonce()
	if err != nil {
		return fmt.Errorf("aTrust anti-MITM request failed: generate nonce: %w", err)
	}
	payload := []byte(fmt.Sprintf("\n            {\n                \"nonce\": \"%s\",\n                \"ticket\": \"%s\"\n            }\n        ", nonce, data.Ticket))

	params := WithSharedParams(nil)
	if s.deviceID != "" {
		params.Set("mobileId", s.deviceID)
	}
	u := s.baseURL + "/controller/v1/public/antiMITMRequest"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u+"?"+params.Encode(), bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-csrf-token", csrfToken)
	req.Header.Set("x-sdp-rid", s.rid)
	req.Header.Set("x-sdp-traceid", s.randSdpId())

	resp, err := s.request(req)
	if err != nil {
		return fmt.Errorf("aTrust anti-MITM request failed: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("aTrust anti-MITM request failed: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("aTrust anti-MITM request failed with HTTP status %d", resp.StatusCode)
	}

	var result struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Data    struct {
			Nonce          string `json:"nonce"`
			AntiMITMEnable int    `json:"antiMITMEnable"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return fmt.Errorf("aTrust anti-MITM request failed: invalid response: %w", err)
	}
	if result.Data.Nonce != nonce {
		return fmt.Errorf("aTrust anti-MITM request nonce mismatch")
	}
	if result.Code == 10000004 {
		return fmt.Errorf("aTrust anti-MITM request denied: session not found")
	}
	if result.Code == 10000008 {
		return fmt.Errorf("aTrust anti-MITM request detected a MITM attack")
	}

	expected := sangforHMAC(sangforSignatureKey(data), body)
	actual := strings.ToUpper(resp.Header.Get("X-Response-Sig"))
	if subtle.ConstantTimeCompare([]byte(actual), []byte(expected)) != 1 {
		return fmt.Errorf("aTrust anti-MITM response signature mismatch")
	}
	return nil
}

// reportBrowserEnv is the original nested browser layout, kept as a fallback.
func (s *Session) reportBrowserEnv(ticket string) error {
	log.Println("Perform POST /controller/v1/public/reportEnv")

	u := s.baseURL + "/controller/v1/public/reportEnv"

	if ticket == "" {
		return fmt.Errorf("ticket is empty")
	}

	payload := map[string]interface{}{
		"ticket":   ticket,
		"deviceId": s.deviceID,
		"env": map[string]interface{}{
			"endpoint": map[string]interface{}{
				"device_id": s.deviceID,
				"device": map[string]interface{}{
					"type": "browser",
				},
				"mac_addresses": s.macAddresses,
			},
		},
	}
	body, _ := json.Marshal(payload)

	req, _ := http.NewRequest("POST", u+"?"+WithSharedParams(nil).Encode(), bytes.NewReader(body))
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Content-Type", "application/json;charset=utf-8")
	req.Header.Set("x-csrf-token", s.csrfToken)
	req.Header.Set("x-sdp-traceid", s.randSdpId())
	req.Header.Set("X-Request-Sig", sangforHMAC(s.signKey, append([]byte("/controller/v1/public/reportEnv?"+WithSharedParams(nil).Encode()), body...)))

	resp, err := s.request(req)
	if err != nil {
		return err
	}
	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return &easyconnect.HTTPStatusError{Status: resp.StatusCode}
	}
	var re struct{ Code *int }
	if err := json.NewDecoder(resp.Body).Decode(&re); err != nil || re.Code == nil {
		return fmt.Errorf("aTrust 环境上报响应无效")
	}
	if *re.Code != 0 {
		return fmt.Errorf("reportEnv failed with code %d", *re.Code)
	}
	return nil
}

type smsMode uint8

const (
	smsModeUnknown smsMode = iota
	smsWithoutAuthID
	smsWithAuthID
)

type authServiceInfo struct {
	AuthName string `json:"authName"`
	AuthID   string `json:"authId"`
	AuthType string `json:"authType"`
	SubType  string `json:"subType"`
}

type gatewayFlag bool

func (v *gatewayFlag) UnmarshalJSON(b []byte) error {
	switch string(b) {
	case "1", "true", `"1"`:
		*v = true
	case "0", "false", "null", `"0"`:
		*v = false
	default:
		return fmt.Errorf("invalid aTrust boolean flag")
	}
	return nil
}

type authStepData struct {
	passwordPolicyData
	Username             string `json:"username"`
	PolicyID             string `json:"policyId"`
	Message              string
	GraphCheckCodeEnable int    `json:"graphCheckCodeEnable"`
	ActionType           string `json:"actionType"`
	Ticket               string `json:"ticket"`
	Env                  struct {
		Need gatewayFlag `json:"need"`
	} `json:"env"`
	Params struct {
		TaskID string `json:"taskId"`
	} `json:"params"`
	SubType         string            `json:"subtype"`
	AuthID          string            `json:"authId"`
	TaskID          string            `json:"taskId"`
	AntiReplayRand  string            `json:"antiReplayRand"`
	NextService     string            `json:"nextService"`
	NextServiceList []authServiceInfo `json:"nextServiceList"`
}

type authStep struct {
	Username       string
	PasswordPolicy PasswordPolicy
	PolicyID       string
	Alert          string
	Rebinding      bool
	ActionType     string
	ReportEnv      bool
	Ticket         string
	TaskID         string
	Nonce          string
	Options        []authServiceInfo
	Service        string
	AuthID         string
	SMSMode        smsMode
}

// Match by method and ID before considering older responses with only an ID.
// A top-level token subtype takes precedence over a different list entry.
func authStepFromData(data authStepData) authStep {
	step := authStep{Service: data.NextService, AuthID: data.AuthID, TaskID: data.TaskID, Nonce: data.AntiReplayRand}
	step.Username = data.Username
	step.PolicyID = data.PolicyID
	step.Alert = data.Message

	step.ActionType = data.ActionType
	step.ReportEnv = bool(data.Env.Need)
	step.Ticket = data.Ticket
	if step.TaskID == "" {
		step.TaskID = data.Params.TaskID
	}
	if step.Service == "auth/sendSms" {
		step.Service = "auth/sms"
	}
	if step.Service == "auth/token" && data.SubType != "" {
		step.Service = tokenService(data.SubType)
		if step.Service == "auth/token" {
			return step
		}
	}
	var fallback *authServiceInfo
	for i := range data.NextServiceList {
		item := &data.NextServiceList[i]
		if data.AuthID != "" && item.AuthID != data.AuthID {
			continue
		}
		kind := item.AuthType
		if kind == "auth/token" {
			if item.SubType == "" && data.SubType != "" {
				kind = tokenService(data.SubType)
			} else {
				kind = tokenService(item.SubType)
			}
		}
		if kind == "auth/sendSms" {
			kind = "auth/sms"
		}
		if kind == "" {
			if fallback == nil {
				fallback = item
			}
			continue
		}
		if step.Service == "" || step.Service == kind || step.Service == "auth/token" && (kind == "auth/https" || kind == "auth/totp" || kind == "auth/radius" || kind == "auth/challenge") {
			step.Service = kind
			step.AuthID = item.AuthID
			fallback = nil
			break
		}
	}
	if fallback != nil && step.AuthID == "" {
		step.AuthID = fallback.AuthID
		if step.Service == "" && step.AuthID != "" {
			step.Service = "auth/sms"
		}
	}
	if step.Service == "auth/token" && len(data.NextServiceList) == 0 {
		step.Service = tokenService(data.SubType)
	}
	if step.Service == "auth/modifyPwd" {
		step.PasswordPolicy = data.passwordPolicyData.policy()
	}
	if step.Service == "auth/sms" {
		step.SMSMode = smsWithoutAuthID
		if step.AuthID != "" {
			step.SMSMode = smsWithAuthID
		}
	}
	if len(data.NextServiceList) > 1 && secondaryName(step.Service) != "" {
		step.Options = data.NextServiceList
	}
	return step
}

func (s *Session) phoneNumber(authID string) ([]string, error) {
	log.Println("Perform GET /passport/v1/public/phoneNumber")

	u := s.baseURL + "/passport/v1/public/phoneNumber"
	params := WithSharedParams(nil)
	if authID != "" {
		params.Set("authId", authID)
	}
	req, _ := http.NewRequest("GET", u+"?"+params.Encode(), nil)
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("x-csrf-token", s.csrfToken)
	req.Header.Set("x-sdp-traceid", s.randSdpId())

	resp, err := s.request(req)
	if err != nil {
		return nil, err
	}
	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(resp.Body)
	body, _ := io.ReadAll(resp.Body)

	var re struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Data    struct {
			PhoneNumber         json.RawMessage `json:"phoneNumber"`
			MaskIdentifierValue string          `json:"maskIdentifierValue"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &re); err != nil {
		return nil, err
	}
	if re.Code != 0 {
		return nil, fmt.Errorf("phoneNumber failed with code %d: %s", re.Code, re.Message)
	}

	phoneNumbers, err := parsePhoneNumbers(re.Data.PhoneNumber)
	if err != nil {
		return nil, err
	}
	if len(phoneNumbers) == 0 && re.Data.MaskIdentifierValue != "" {
		phoneNumbers = append(phoneNumbers, re.Data.MaskIdentifierValue)
	}
	return phoneNumbers, nil
}

func parsePhoneNumbers(raw json.RawMessage) ([]string, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return nil, nil
	}

	if raw[0] == '[' {
		var phoneNumbers []string
		if err := json.Unmarshal(raw, &phoneNumbers); err != nil {
			return nil, fmt.Errorf("parse phoneNumber list: %w", err)
		}
		return phoneNumbers, nil
	}

	var phoneNumber string
	if err := json.Unmarshal(raw, &phoneNumber); err != nil {
		return nil, fmt.Errorf("parse phoneNumber: %w", err)
	}
	if phoneNumber == "" {
		return nil, nil
	}
	return []string{phoneNumber}, nil
}

func (s *Session) authSms(step authStep) error {
	log.Println("Perform GET /passport/v1/auth/sms")
	u := s.baseURL + "/passport/v1/auth/sms"
	params := WithSharedParams(url.Values{
		"action": {"sendsms"},
	})
	switch step.SMSMode {
	case smsWithAuthID:
		if step.AuthID == "" {
			return fmt.Errorf("SMS authentication requires authId")
		}
		params.Set("isPrevEffect", "0")
		params.Set("taskId", step.TaskID)
		params.Set("authId", step.AuthID)
	case smsWithoutAuthID:
		// The stateful SMS flow does not use authId.
	default:
		return fmt.Errorf("unknown SMS authentication mode")
	}
	req, _ := http.NewRequest("GET", u+"?"+params.Encode(), nil)
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("x-csrf-token", s.csrfToken)
	req.Header.Set("x-sdp-traceid", s.randSdpId())

	resp, err := s.request(req)
	if err != nil {
		return err
	}
	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(resp.Body)
	body, _ := io.ReadAll(resp.Body)
	log.DebugPrintf("Received send sms: %s", string(body))

	var re struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Data    struct {
			Tips string `json:"tips"`
		}
	}
	err = json.Unmarshal(body, &re)
	if err != nil {
		return err
	}
	log.DebugPrintf("Parsed send sms: %+v", re)

	if re.Code != 0 && re.Code != 75500401 {
		diag.Printf(s.ctx, "atrust.sms code=%d", re.Code)
		return fmt.Errorf("authSms failed with code %d: %s", re.Code, re.Message)
	}

	log.Println("SMS requested")

	return nil
}

func (s *Session) smsCheckCode(step authStep, recipient string) (authStep, error) {
	log.Println("Perform POST /passport/v1/auth/sms")

	challenge := authchallenge.CodeChallenge{
		Kind:                 authchallenge.CodeSMS,
		Recipient:            recipient,
		Message:              "Please enter the SMS verification code:",
		CanSkipSecondaryAuth: true,
	}
	response, err := s.challengeHandler.HandleCodeChallenge(challenge)
	if err != nil {
		return authStep{}, fmt.Errorf("complete secondary SMS challenge: %w", err)
	}
	return s.secondarySMSCheckCodeImpl(step, response.Code, response.SkipSecondaryAuth)
}

func (s *Session) secondarySMSCheckCodeImpl(step authStep, code string, skipSecondaryAuth bool) (authStep, error) {
	u := s.baseURL + "/passport/v1/auth/sms"
	params := WithSharedParams(url.Values{
		"action": {"checkcode"},
	})

	skipSecondaryAuthStr := "0"
	if skipSecondaryAuth {
		skipSecondaryAuthStr = "1"
	}

	var req *http.Request
	switch step.SMSMode {
	case smsWithoutAuthID:
		form := url.Values{
			"code":              {code},
			"skipSecondaryAuth": {skipSecondaryAuthStr},
		}
		req, _ = http.NewRequest("POST", u+"?"+params.Encode(), strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	case smsWithAuthID:
		if step.AuthID == "" {
			return authStep{}, fmt.Errorf("SMS authentication requires authId")
		}
		payload := map[string]any{
			"isPrevEffect":      step.ActionType == "prevEffect",
			"code":              code,
			"skipSecondaryAuth": skipSecondaryAuthStr,
			"taskId":            step.TaskID,
			"authId":            step.AuthID,
		}
		bdy, _ := json.Marshal(payload)
		req, _ = http.NewRequest("POST", u+"?"+params.Encode(), bytes.NewReader(bdy))
		req.Header.Set("Content-Type", "application/json;charset=utf-8")
	default:
		return authStep{}, fmt.Errorf("unknown SMS authentication mode")
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("x-csrf-token", s.csrfToken)
	req.Header.Set("x-sdp-traceid", s.randSdpId())

	resp, err := s.request(req)
	if err != nil {
		return authStep{}, err
	}
	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(resp.Body)
	body, _ := io.ReadAll(resp.Body)
	log.DebugPrintf("Received sms check: %s", string(body))

	var re struct {
		Code    int          `json:"code"`
		Message string       `json:"message"`
		Data    authStepData `json:"data"`
	}
	err = json.Unmarshal(body, &re)
	if err != nil {
		return authStep{}, err
	}
	log.DebugPrintf("Parsed sms check: %+v", re)

	if re.Code != 0 {
		diag.Printf(s.ctx, "atrust.sms_check code=%d", re.Code)
		return authStep{}, fmt.Errorf("smsCheckCode failed with code %d: %s", re.Code, re.Message)
	}

	return authStepFromData(re.Data), nil
}

func (s *Session) onlineInfo() (string, error) {
	var r struct {
		Code *int
		Data struct {
			Username string
			IsOnline *gatewayFlag
		}
	}
	if err := s.passportJSON("user/onlineInfo", nil, nil, &r); err != nil {
		return "", err
	}
	if r.Code == nil || *r.Code != 0 || r.Data.IsOnline != nil && !*r.Data.IsOnline {
		return "", ErrSessionInvalid
	}
	return r.Data.Username, nil
}

const clientResourcePath = "/controller/v1/user/clientResource"

func (s *Session) ClientResource() ([]byte, error) {
	return s.clientResource(s.ctx, map[string]any{
		"sdpPolicy": struct{}{}, "appList": struct{}{}, "favoriteAppList": struct{}{},
		"featureCenter": struct{}{},
		"uemSpace":      map[string]any{"params": map[string]string{"action": "login"}},
	}, false)
}

// RefreshAppList only requests the authenticated resource snapshot. In
// particular, never repeat the login action or request a credential exchange.
func (s *Session) RefreshAppList(ctx context.Context) ([]byte, error) {
	return s.clientResource(ctx, map[string]any{"appList": struct{}{}}, true)
}

func (s *Session) clientResource(ctx context.Context, modules map[string]any, refresh bool) ([]byte, error) {
	log.Println("Perform POST /controller/v1/user/clientResource")
	u := s.baseURL + clientResourcePath
	bdy, err := json.Marshal(map[string]any{"resourceType": modules})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u+"?"+WithSharedParams(nil).Encode(), bytes.NewReader(bdy))
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Content-Type", "application/json;charset=utf-8")
	req.Header.Set("x-csrf-token", s.csrfToken)
	req.Header.Set("x-sdp-traceid", s.randSdpId())

	resp, err := s.request(req)
	if err != nil {
		return nil, err
	}
	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(resp.Body)
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return nil, ErrSessionInvalid
	}
	if resp.StatusCode != http.StatusOK {
		return nil, &easyconnect.HTTPStatusError{Status: resp.StatusCode}
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil || !s.spaEnabled {
		return body, err
	}
	peer, origin := s.spaResponsePeer(resp, http.MethodPost, clientResourcePath)
	if peer == nil {
		// Only the initial, explicitly insecure gateway-only mode is
		// allowed here. ConfigureSPANodes limits it to the original address.
		cfg := s.client.Transport.(*http.Transport).TLSClientConfig
		if refresh || origin != "unverified" || cfg == nil || !cfg.InsecureSkipVerify || cfg.VerifyConnection != nil {
			return nil, fmt.Errorf("aTrust SPA resource response: %s", origin)
		}
	}
	if bytes.Contains(body, []byte(`"udpSpa"`)) {
		s.inspectResourceSPA(body, refresh, peer, origin)
	}
	if bytes.Contains(body, []byte(`"spaSeed"`)) {
		diag.Printf(s.ctx, "atrust.spa resource_seed=%s exchange=unsupported", spaResourceSeedStatus(body))
	}
	return body, nil
}

func (s *Session) checkCode() ([]byte, error) {
	log.Println("Perform GET /passport/v1/public/checkCode")

	u := s.baseURL + "/passport/v1/public/checkCode"
	params := WithSharedParams(url.Values{
		"rnd": {strconv.FormatInt(time.Now().UnixMilli(), 10)},
	})
	req, err := http.NewRequestWithContext(s.ctx, http.MethodGet, u+"?"+params.Encode(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Accept", "image/png,image/jpeg,image/gif")
	resp, err := s.request(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("aTrust 验证码下载失败: %w", &easyconnect.HTTPStatusError{Status: resp.StatusCode})
	}
	const maxSize = 4 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSize+1))
	if err != nil {
		return nil, fmt.Errorf("aTrust 验证码读取失败: %w", err)
	}
	if len(body) == 0 || len(body) > maxSize {
		return nil, fmt.Errorf("aTrust 验证码图片为空或超过 4 MiB")
	}
	return body, nil
}

func parsePortalStep(redirectLocation, baseHost string, scan bool) (authStep, error) {
	redirectURL, err := url.Parse(redirectLocation)
	if err != nil || strings.Contains(redirectLocation, "#") {
		return authStep{}, fmt.Errorf("aTrust 登录跳转地址无效")
	}
	// qrcode_middle.html is a gateway response to the verified callback.
	// Never accept a portal URL pasted into the browser challenge itself.
	middle := scan && redirectURL.EscapedPath() == "/portal/qrcode_middle.html"
	if middle && strings.HasPrefix(redirectLocation, "/portal/") {
		redirectURL.Scheme, redirectURL.Host = "https", baseHost
	}
	if !sameGateway(redirectURL, baseHost) || !middle && redirectURL.EscapedPath() != "/portal/shortcut.html" {
		return authStep{}, fmt.Errorf("aTrust 登录跳转地址与网关不匹配")
	}
	queries, err := url.ParseQuery(redirectURL.RawQuery)
	if err != nil || len(queries["data"]) > 1 || !middle && !queries.Has("data") {
		return authStep{}, fmt.Errorf("aTrust 登录跳转缺少有效的认证结果")
	}
	var data authStepData
	if queries.Has("data") {
		if err := json.Unmarshal([]byte(queries.Get("data")), &data); err != nil {
			return authStep{}, err
		}
	}
	if len(queries["type"]) > 1 || queries.Get("type") == "common_error" || queries.Has("error") {
		return authStep{}, fmt.Errorf("aTrust 浏览器认证失败")
	}
	// Both portal pages can carry the next challenge alongside data.
	// Canonicalize the two spellings before choosing a token method.
	if queries.Has("subType") {
		if queries.Has("subtype") && !slices.Equal(queries["subtype"], queries["subType"]) {
			return authStep{}, fmt.Errorf("aTrust 浏览器认证结果冲突")
		}
		queries["subtype"] = queries["subType"]
	}
	fields := map[string]*string{
		"nextService": &data.NextService, "subtype": &data.SubType,
		"authId": &data.AuthID, "taskId": &data.TaskID,
		"actionType": &data.ActionType, "policyId": &data.PolicyID,
	}
	if middle {
		fields["ticket"] = &data.Ticket
	}
	for name, dst := range fields {
		if !queries.Has(name) {
			continue
		}
		if len(queries[name]) != 1 || *dst != "" && *dst != queries.Get(name) {
			return authStep{}, fmt.Errorf("aTrust 浏览器认证结果冲突")
		}
		*dst = queries.Get(name)
	}
	if data.Params.TaskID != "" && data.TaskID != "" && data.Params.TaskID != data.TaskID {
		return authStep{}, fmt.Errorf("aTrust 浏览器认证结果冲突")
	}
	if queries.Has("nextServiceList") {
		var options []authServiceInfo
		if len(queries["nextServiceList"]) != 1 || json.Unmarshal([]byte(queries.Get("nextServiceList")), &options) != nil || options == nil {
			return authStep{}, fmt.Errorf("aTrust 浏览器二次认证列表无效")
		}
		if data.NextServiceList != nil && !slices.Equal(data.NextServiceList, options) {
			return authStep{}, fmt.Errorf("aTrust 浏览器认证结果冲突")
		}
		data.NextServiceList = options
	}
	if data.Ticket == "" && data.NextService == "" {
		return authStep{}, fmt.Errorf("invalid portal data")
	}
	return authStepFromData(data), nil
}
