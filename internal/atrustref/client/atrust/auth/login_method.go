package auth

import "fmt"

type LoginMethodOptions struct {
	AuthType string
	Username string
	Password string
	Phone    string
	Domain   string
}

func NewLoginMethod(options LoginMethodOptions) (LoginMethod, error) {
	authType := options.AuthType
	if authType == "" {
		switch {
		case options.Username != "" && options.Password != "":
			authType = "auth/psw"
		case options.Phone != "":
			authType = "auth/smsCheckCode"
		}
	}

	switch authType {
	case "portal", "auth/one_key":
		return Handoff{Portal: options.AuthType == "portal"}, nil
	case "auth/qrcode":
		return QRLogin{options.Domain}, nil
	case "auth/cert":
		return CertificateLogin{options.Domain}, nil
	case "auth/dingtalk", "auth/govDingtalk", "auth/feishu", "auth/qywechat":
		return ProviderLogin{options.AuthType, options.Domain}, nil
	case "auth/oauth2":
		return OAuthLogin{options.Domain}, nil
	case "auth/psw":
		return PasswordLogin{Username: options.Username, Password: options.Password, Domain: options.Domain}, nil
	case "auth/cas":
		return CASLogin{Domain: options.Domain}, nil
	case "auth/httpsOauth2":
		return HTTPSOauth2Login{Domain: options.Domain}, nil
	case "auth/smsCheckCode":
		return SMSLogin{Phone: options.Phone, Domain: options.Domain}, nil
	case "":
		return nil, nil
	default:
		return nil, fmt.Errorf("unsupported auth type: %s", authType)
	}
}
