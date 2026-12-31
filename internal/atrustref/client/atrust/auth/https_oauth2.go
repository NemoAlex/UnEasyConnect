package auth

import "uneasyconnect/internal/atrustref/client/authchallenge"

type HTTPSOauth2Login struct{ Domain string }

func (m HTTPSOauth2Login) AuthType() string {
	return "auth/httpsOauth2"
}

func (m HTTPSOauth2Login) LoginDomain() string {
	return m.Domain
}

func (m HTTPSOauth2Login) login(s *Session, info AuthInfo) error {
	return s.externalCallback(authchallenge.ExternalLoginOAuth2, info, m.Domain, "")
}

type OAuthLogin struct{ Domain string }

func (OAuthLogin) AuthType() string      { return "auth/oauth2" }
func (m OAuthLogin) LoginDomain() string { return m.Domain }
func (m OAuthLogin) login(s *Session, info AuthInfo) error {
	return s.externalCallback(authchallenge.ExternalLoginOAuth2, info, m.Domain, "/passport/v1/auth/oauth2")
}
