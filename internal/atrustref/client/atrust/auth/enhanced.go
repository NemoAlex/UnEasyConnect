package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	diag "uneasyconnect/internal/diagnostic"
	"uneasyconnect/internal/protocol"
)

const (
	alreadyLoggedIn        = 75500006
	previousEffectRequired = 73700001
)

// A business error is distinct from a transport error. Only the concurrency
// response to authCheck is retryable; never replay a credential POST.
type stepResponse struct {
	Code    *int         `json:"code"`
	Message string       `json:"message"`
	Data    authStepData `json:"data"`
}

func (s *Session) passportJSON(path string, query url.Values, payload, result any) error {
	return s.passportJSONContext(s.ctx, path, query, payload, result)
}

func (s *Session) passportJSONContext(ctx context.Context, path string, query url.Values, payload, result any) error {
	method := http.MethodGet
	var body io.Reader
	if payload != nil {
		if form, ok := payload.(url.Values); ok {
			body = bytes.NewBufferString(form.Encode())
		} else {
			b, err := json.Marshal(payload)
			if err != nil {
				return err
			}
			body = bytes.NewReader(b)
		}
		method = http.MethodPost
	}
	req, err := http.NewRequestWithContext(ctx, method, s.baseURL+"/passport/v1/"+path+"?"+WithSharedParams(query).Encode(), body)
	if err != nil {
		return err
	}
	s.setAuthJSONHeaders(req)
	if _, ok := payload.(url.Values); ok {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	var resp *http.Response
	switch {
	case method == http.MethodPost && (path == "auth/psw" || path == "auth/smsCheckCode"):
		header, envErr := s.getEnv(ctx)
		if envErr != nil {
			return envErr
		}
		req.Header.Set("X-Sdp-Env", header)
		resp, err = s.envRequest(req)
		if err != nil {
			return fmt.Errorf("aTrust %s: %w", path, err)
		}
	case path == qrStatusPath:
		// The polling context is already tied to the session. Per-request
		// traces at 5 Hz would scroll the terminal QR code out of view.
		resp, err = s.client.Do(req)
	default:
		resp, err = s.request(req)
	}
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("aTrust %s: %w", path, &protocol.HTTPStatusError{Status: resp.StatusCode})
	}
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if json.Unmarshal(data, result) != nil {
		return fmt.Errorf("aTrust %s 返回的认证数据无效", path)
	}
	var meta struct{ Code *int }
	if path != qrStatusPath && json.Unmarshal(data, &meta) == nil && meta.Code != nil {
		diag.Printf(s.ctx, "atrust.response endpoint=%s code=%d", diag.Endpoint(path), *meta.Code)
	}
	return nil
}

func (s *Session) requestStep(path string, query url.Values, payload any) (authStep, error) {
	for attempt := 1; ; attempt++ {
		var r stepResponse
		if err := s.passportJSON(path, query, payload, &r); err != nil {
			return authStep{}, err
		}
		if r.Code == nil {
			return authStep{}, fmt.Errorf("aTrust %s 缺少结果码", path)
		}
		switch *r.Code {
		case 0:
			if r.Data.Message == "" {
				r.Data.Message = r.Message
			}
			return authStepFromData(r.Data), nil
		case alreadyLoggedIn:
			s.reusedLogin = true
			return authStep{}, nil
		case 75500000:
			if path == "auth/authCheck" && r.Message == "failed in concurrency login" && attempt < 4 {
				if err := s.ctx.Err(); err != nil {
					return authStep{}, err
				}
				continue
			}
		}
		return authStep{}, fmt.Errorf("aTrust %s failed with code %d", path, *r.Code)
	}
}

func (s *Session) authCheck() (authStep, error) {
	return s.requestStep("auth/authCheck", nil, nil)
}
func (s *Session) accessCheck() (authStep, error) {
	return s.requestStep("auth/accessCheck", nil, map[string]int64{"rnd": time.Now().UnixMilli()})
}

func (s *Session) completeEnhancedAuth(step authStep) (authStep, error) {
	if step.TaskID == "" {
		return authStep{}, fmt.Errorf("aTrust 增强认证缺少 taskId")
	}
	next, err := s.requestStep("user/preEnhancedAuth", url.Values{"taskId": {step.TaskID}}, map[string]string{"taskId": step.TaskID})
	if err != nil {
		return authStep{}, err
	}
	if next.Service == "" {
		return authStep{}, fmt.Errorf("aTrust 增强认证未返回下一步")
	}
	if next.TaskID == "" {
		next.TaskID = step.TaskID
	}
	return next, nil
}
