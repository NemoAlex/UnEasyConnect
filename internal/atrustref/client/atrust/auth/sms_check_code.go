package auth

import (
	"fmt"

	"uneasyconnect/internal/atrustref/client/authchallenge"
	"uneasyconnect/internal/atrustref/log"
	"uneasyconnect/internal/protocol"
)

type SMSLogin struct {
	Phone         string
	Domain        string
	GraphCodeFile string
}

func (m SMSLogin) AuthType() string {
	return "auth/smsCheckCode"
}

func (m SMSLogin) LoginDomain() string {
	return m.Domain
}

func (m SMSLogin) login(s *Session, _ AuthInfo) error {
	if s.nonInteractive {
		return fmt.Errorf("aTrust 手机号登录需要交互式终端或桌面版")
	}
	phone, err := SMSPhone(m.Phone)
	if err != nil {
		return err
	}
	if err := s.loginAuthSmsCheckCode(phone, m.Domain, m.GraphCodeFile); err != nil {
		return err
	}
	s.username = smsUsername(phone, m.Domain)
	return nil
}

func smsUsername(phone, domain string) string {
	return phone + "@" + domain
}

func (s *Session) loginAuthSmsCheckCode(phone, loginDomain, graphCodeFile string) error {
	sendSmsProcess := func(graphCheckCode string) (int, error) {
		return s.sendSms(phone, loginDomain, graphCheckCode)
	}
	err := s.withGraphCheckCode(sendSmsProcess, graphCodeFile)
	if err != nil {
		return err
	}

	challenge := authchallenge.CodeChallenge{
		Kind:      authchallenge.CodeSMS,
		Recipient: protocol.MaskPhone(phone),
		Message:   "Please enter the SMS verification code:",
	}
	response, err := s.challengeHandler.HandleCodeChallenge(challenge)
	if err != nil {
		return fmt.Errorf("complete primary SMS challenge: %w", err)
	}
	smsCheckCodeProcess := func(graphCheckCode string) (int, error) {
		return s.smsCheckCodeImpl(response.Code, phone, loginDomain, graphCheckCode)
	}
	return s.withGraphCheckCode(smsCheckCodeProcess, graphCodeFile)
}

func (s *Session) sendSms(phone, loginDomain, graphCheckCode string) (int, error) {
	log.Println("Perform POST /passport/v1/public/sendSms")

	data := map[string]interface{}{
		"phone":          phone + "@" + loginDomain,
		"graphCheckCode": graphCheckCode,
	}

	return s.primaryStep("public/sendSms", data)
}

func (s *Session) smsCheckCodeImpl(code, phone, loginDomain, graphCheckCode string) (int, error) {
	log.Println("Perform POST /passport/v1/auth/smsCheckCode")

	data := map[string]interface{}{
		"code":  code,
		"phone": phone + "@" + loginDomain,
	}

	if graphCheckCode != "" {
		data["graphCheckCode"] = graphCheckCode
	}
	return s.primaryStep("auth/smsCheckCode", data)
}
