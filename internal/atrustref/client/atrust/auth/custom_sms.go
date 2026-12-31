package auth

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"

	"uneasyconnect/internal/atrustref/client/authchallenge"
	diag "uneasyconnect/internal/diagnostic"
)

func (s *Session) completeCustomSMS(step authStep) (authStep, error) {
	if err := s.sendCustomSMS(step); err != nil {
		return authStep{}, err
	}

	challenge := authchallenge.CodeChallenge{
		Kind:    authchallenge.CodeSMS,
		Message: "Please enter the SMS verification code:",
	}
	response, err := s.challengeHandler.HandleCodeChallenge(challenge)
	if err != nil {
		return authStep{}, fmt.Errorf("complete custom SMS challenge: %w", err)
	}
	return s.customSMSCheckCode(step, response.Code)
}

func (s *Session) sendCustomSMS(step authStep) error {
	log.Println("Perform POST /passport/v1/auth/customSms")

	payload := struct {
		IsPrevEffect string `json:"isPrevEffect"`
		TaskID       string `json:"taskId"`
	}{
		IsPrevEffect: "0",
		TaskID:       step.TaskID,
	}
	if step.ActionType == "prevEffect" {
		payload.IsPrevEffect = "1"
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	u := s.baseURL + "/passport/v1/auth/customSms"
	params := WithSharedParams(url.Values{
		"action": {"sendcustomsms"},
	})
	req, err := http.NewRequest("POST", u+"?"+params.Encode(), bytes.NewReader(body))
	if err != nil {
		return err
	}
	s.setAuthJSONHeaders(req)

	resp, err := s.request(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	body, err = io.ReadAll(resp.Body)
	if err != nil {
		return err
	}

	var result struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Data    struct {
			Tips string `json:"tips"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return err
	}
	diag.Printf(s.ctx, "atrust.custom_sms code=%d", result.Code)
	if result.Code != 0 {
		return fmt.Errorf("sendCustomSMS failed with code %d: %s", result.Code, result.Message)
	}

	log.Println("Custom SMS requested")
	return nil
}

func (s *Session) customSMSCheckCode(step authStep, code string) (authStep, error) {
	log.Println("Perform POST /passport/v1/auth/customSms")

	payload := struct {
		IsPrevEffect      bool   `json:"isPrevEffect"`
		CustomCode        string `json:"customCode"`
		SkipSecondaryAuth string `json:"skipSecondaryAuth"`
		TaskID            string `json:"taskId"`
	}{
		IsPrevEffect:      step.ActionType == "prevEffect",
		CustomCode:        code,
		SkipSecondaryAuth: "0",
		TaskID:            step.TaskID,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return authStep{}, err
	}

	u := s.baseURL + "/passport/v1/auth/customSms"
	params := WithSharedParams(url.Values{
		"action": {"checkcustomcode"},
	})
	req, err := http.NewRequest("POST", u+"?"+params.Encode(), bytes.NewReader(body))
	if err != nil {
		return authStep{}, err
	}
	s.setAuthJSONHeaders(req)

	resp, err := s.request(req)
	if err != nil {
		return authStep{}, err
	}
	defer resp.Body.Close()

	body, err = io.ReadAll(resp.Body)
	if err != nil {
		return authStep{}, err
	}

	var result struct {
		Code    int          `json:"code"`
		Message string       `json:"message"`
		Data    authStepData `json:"data"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return authStep{}, err
	}
	diag.Printf(s.ctx, "atrust.custom_sms code=%d", result.Code)
	if result.Code != 0 {
		return authStep{}, fmt.Errorf("customSMSCheckCode failed with code %d: %s", result.Code, result.Message)
	}

	return authStepFromData(result.Data), nil
}

func (s *Session) setAuthJSONHeaders(req *http.Request) {
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Content-Type", "application/json;charset=utf-8")
	req.Header.Set("x-csrf-token", s.csrfToken)
	req.Header.Set("x-sdp-traceid", s.randSdpId())
}
