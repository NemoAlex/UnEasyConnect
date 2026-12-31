package auth

import "uneasyconnect/internal/atrustref/client/authchallenge"

type CASLogin struct{ Domain string }

func (m CASLogin) AuthType() string {
	return "auth/cas"
}

func (m CASLogin) LoginDomain() string {
	return m.Domain
}

func (m CASLogin) login(s *Session, info AuthInfo) error {
	return s.externalCallback(authchallenge.ExternalLoginCAS, info, m.Domain, "")
}
