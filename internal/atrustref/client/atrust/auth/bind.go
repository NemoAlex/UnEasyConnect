package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode"

	"uneasyconnect/internal/atrustref/client/authchallenge"
	"uneasyconnect/internal/atrustref/log"
	diag "uneasyconnect/internal/diagnostic"
)

const (
	deviceNeedRemoval     = 1
	deviceInApproval      = 2
	deviceNeedApply       = 3
	terminalApplyRequired = 75500500
	terminalInApproval    = 75500501
)

type bindAuthDeviceResponse struct {
	Code    *int               `json:"code"`
	Message string             `json:"message"`
	Data    bindAuthDeviceData `json:"data"`
}

type bindAuthDeviceData struct {
	authStepData
	Tips          string `json:"tips"`
	LastApplyInfo struct {
		Status int `json:"status"`
	} `json:"lastApplyInfo"`
	BindStatus        int                 `json:"bindStatus"`
	CurBindNum        int                 `json:"curBindNum"`
	BindNumLimit      int                 `json:"bindNumLimit"`
	TrustedDeviceList []trustedDeviceInfo `json:"trustedDeviceList"`
}

type trustedDeviceInfo struct {
	ID         string `json:"id"`
	DeviceName string `json:"deviceName"`
	DeviceType string `json:"deviceType"`
	OS         string `json:"os"`
	BindTime   string `json:"bindTime"`
}

func (s *Session) bindAuthDevice() (authStep, error) {
	unbindList, reason := "[]", ""
	for {
		result, err := s.requestBindAuthDevice(unbindList, reason)
		if err != nil {
			return authStep{}, err
		}
		// A later challenge can require the other action or enhanced auth.
		// Neither an unbind list nor a reason may be replayed.
		unbindList, reason = "[]", ""
		switch result.Data.BindStatus {
		case deviceNeedRemoval:
			if s.deviceUnbindSent {
				return authStep{}, errors.New("解绑后可信设备数量仍超限，请核对设备列表")
			}
			unbindList, err = s.selectTrustedDevices(result)
			if err != nil {
				return authStep{}, err
			}
			s.deviceUnbindSent = true
		case deviceNeedApply:
			if s.deviceApplySent {
				return authStep{}, errors.New("VPN 服务器再次要求提交可信设备申请，请核对申请状态")
			}
			if s.nonInteractive || s.challengeHandler == nil {
				return authStep{}, errors.New("需要申请添加可信设备，请手动连接并填写申请理由")
			}
			message := "添加可信设备需经管理员审批。请填写 5 至 1024 个字符的申请理由。"
			if tips := strings.TrimSpace(result.Data.Tips); tips != "" && len([]rune(tips)) <= 120 &&
				!strings.Contains(tips, "<") && strings.IndexFunc(tips, func(r rune) bool { return !unicode.IsPrint(r) }) < 0 {
				message += "\nVPN 服务器提示：" + tips
			}
			answer, err := s.challengeHandler.HandleCodeChallenge(authchallenge.CodeChallenge{
				Kind:    authchallenge.CodeDeviceApply,
				Message: message,
			})
			if err != nil {
				return authStep{}, err
			}
			reason = strings.TrimSpace(answer.Code)
			if !authchallenge.ValidDeviceReason(reason) {
				return authStep{}, errors.New("可信设备申请理由需为 5 至 1024 个字符，不能包含控制字符")
			}
			s.deviceApplySent = true
		case deviceInApproval:
			switch result.Data.LastApplyInfo.Status {
			case 2:
				return authStep{}, errors.New("可信设备申请已通过，请重新连接以完成绑定")
			case 3:
				return authStep{}, errors.New("可信设备申请已被驳回，请联系管理员")
			default:
				return authStep{}, errors.New("可信设备申请正在等待管理员审批，请在通过后重新连接")
			}
		case 0:
			step := authStepFromData(result.Data.authStepData)
			if step.Service == "auth/bindAuthDevice" {
				return authStep{}, errors.New("VPN 服务器未返回下一步可信设备绑定指引，请核对绑定状态")
			}
			return step, nil
		default:
			return authStep{}, fmt.Errorf("无法识别可信设备绑定状态（%d），请联系管理员", result.Data.BindStatus)
		}
	}
}

func (s *Session) selectTrustedDevices(result bindAuthDeviceResponse) (string, error) {
	if s.nonInteractive || s.challengeHandler == nil {
		return "", fmt.Errorf("aTrust 可信设备超限，请手动连接并选择要解绑的设备")
	}
	if len(result.Data.TrustedDeviceList) == 0 {
		return "", fmt.Errorf("bindAuthDevice needs a trusted device unbound, but the server sent no trustedDeviceList")
	}

	need := max(1, result.Data.CurBindNum-result.Data.BindNumLimit+1)

	if need > len(result.Data.TrustedDeviceList) {
		return "", fmt.Errorf("可信设备列表不足，无法完成解绑")
	}
	var choices []string
	seen := map[string]bool{}
	var message strings.Builder
	if result.Message != "" {
		fmt.Fprintf(&message, "%s\n", result.Message)
	}
	for i, device := range result.Data.TrustedDeviceList {
		if device.ID == "" || seen[device.ID] {
			return "", fmt.Errorf("可信设备标识为空或重复")
		}
		seen[device.ID] = true
		details := []string{}
		for _, value := range []string{device.DeviceName, device.OS, device.DeviceType, device.BindTime, device.ID} {
			if value != "" {
				details = append(details, value)
			}
		}
		label := strings.Join(details, " · ")
		choices = append(choices, label)
		fmt.Fprintf(&message, "%d) %s\n", i+1, label)
	}
	fmt.Fprintf(&message, "Trusted devices: %d/%d, enter %d number(s) to unbind, comma separated:", result.Data.CurBindNum, result.Data.BindNumLimit, need)

	response, err := s.challengeHandler.HandleCodeChallenge(authchallenge.CodeChallenge{
		Kind:     authchallenge.CodeDevice,
		Choices:  choices,
		Required: need,
		Message:  message.String(),
	})
	if err != nil {
		return "", fmt.Errorf("complete trusted device challenge: %w", err)
	}

	numbers := strings.Split(response.Code, ",")
	if len(numbers) != need {
		return "", fmt.Errorf("need %d trusted device number(s), got %d", need, len(numbers))
	}
	unbindIDs := make([]string, 0, need)
	for _, number := range numbers {
		index, err := strconv.Atoi(strings.TrimSpace(number))
		if err != nil || index < 1 || index > len(result.Data.TrustedDeviceList) {
			return "", errors.New("可信设备编号无效")
		}
		id := result.Data.TrustedDeviceList[index-1].ID
		if !seen[id] {
			return "", fmt.Errorf("不能重复选择同一台设备")
		}
		delete(seen, id)
		unbindIDs = append(unbindIDs, id)
	}
	unbindList, err := json.Marshal(unbindIDs)
	if err != nil {
		return "", err
	}
	return string(unbindList), nil
}

func (s *Session) requestBindAuthDevice(unbindList, reason string) (bindAuthDeviceResponse, error) {
	log.Println("Perform POST /passport/v1/auth/bindAuthDevice")

	var result bindAuthDeviceResponse
	payload := map[string]string{"unbindList": unbindList, "reason": reason}
	if err := s.passportJSON("auth/bindAuthDevice", nil, payload, &result); err != nil {
		if unbindList != "[]" || reason != "" {
			return bindAuthDeviceResponse{}, errors.New("可信设备操作结果未知，请核实后手动连接")
		}
		return bindAuthDeviceResponse{}, err
	}
	if result.Code == nil {
		return bindAuthDeviceResponse{}, fmt.Errorf("aTrust 设备绑定缺少结果码")
	}
	diag.Printf(s.ctx, "atrust.bind code=%d status=%d", *result.Code, result.Data.BindStatus)
	switch *result.Code {
	case previousEffectRequired:
		if result.Data.Params.TaskID == "" {
			return bindAuthDeviceResponse{}, fmt.Errorf("aTrust 设备增强认证缺少 taskId")
		}
		result.Data.NextService = "user/preEnhancedAuth"
		result.Data.TaskID = result.Data.Params.TaskID
		result.Data.BindStatus = 0
	case terminalApplyRequired:
		if result.Data.BindStatus != deviceInApproval {
			result.Data.BindStatus = deviceNeedApply
		}
	case terminalInApproval:
		result.Data.BindStatus = deviceInApproval
	case 0:
	default:
		return bindAuthDeviceResponse{}, fmt.Errorf("aTrust 可信设备绑定失败（%d）", *result.Code)
	}
	return result, nil
}
