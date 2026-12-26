package client

import (
	"strings"
	"testing"
	"uneasyconnect/internal/easyconnect"
)

func TestSMSRecipientTerminal(t *testing.T) {
	var out strings.Builder
	ch := easyconnect.Challenge{Kind: "sms-phone", Required: 1, Choices: []string{"****1234", "****5678"}}
	v, err := promptSelection(ch, &out, func() (string, error) { return "2", nil })
	if err != nil || v != "2" || !strings.Contains(out.String(), "短信接收号码") {
		t.Fatal("selection", err)
	}
	sent := 0
	ch = easyconnect.Challenge{Kind: "sms", SMSStatus: easyconnect.SMSResendStatus{RequiresSend: true}, ResendSMS: func() (easyconnect.SMSResendStatus, error) {
		sent++
		return easyconnect.SMSResendStatus{}, nil
	}}
	values := []string{"111111", "/resend", "222222"}
	code, err := promptSMS(ch, &out, func() (string, error) { v := values[0]; values = values[1:]; return v, nil })
	if err != nil || sent != 1 || code != "222222" || !strings.Contains(out.String(), "/resend") {
		t.Fatal("failed to wait for explicit send")
	}
}
