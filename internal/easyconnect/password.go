package easyconnect

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strconv"
)

// PasswordChangeRequired means the password was accepted but policy blocks login.
// Its session is kept separate from the authenticated tunnel session.
type PasswordChangeRequired struct{ Code int }

func (e *PasswordChangeRequired) Error() string {
	return fmt.Sprintf("VPN server requires password change (policy code %d)", e.Code)
}

type PasswordPolicy struct {
	Message   string
	MinLength int
	csrf      string
}

func (c *Client) PasswordPolicy(ctx context.Context) (PasswordPolicy, error) {
	if c.passwordSession == "" {
		return PasswordPolicy{}, errors.New("no pending password change")
	}
	c.session = c.passwordSession
	defer func() { c.session = "" }()
	fields, err := c.request(ctx, "GET", "/por/perinfo.csp?apiversion=1&apitype=0&pwp_errorcode="+strconv.Itoa(c.passwordCode), nil)
	if err != nil {
		return PasswordPolicy{}, err
	}
	if fields["ErrorCode"] != "1" {
		code, parseErr := strconv.Atoi(fields["ErrorCode"])
		if parseErr != nil {
			return PasswordPolicy{}, errors.New("VPN 服务器未返回有效的改密策略状态，未提交新密码")
		}
		return PasswordPolicy{}, fmt.Errorf("查询改密策略失败：ErrorCode=%d (%s)", code, passwordChangeReason(code))
	}
	switch fields["FLAG_CHG_PSW"] {
	case "1":
	case "0":
		return PasswordPolicy{}, errors.New("VPN 服务器未开放自助改密，请联系管理员 (VPN server did not permit password change)")
	default:
		return PasswordPolicy{}, errors.New("VPN 服务器未明确允许修改密码，未提交新密码")
	}
	if err := c.updateAuthSession(fields); err != nil {
		return PasswordPolicy{}, err
	}
	c.passwordSession = c.session
	if csrf := fields["CSRF_RAND_CODE"]; csrf == "" || csrf == "-1" {
		return PasswordPolicy{}, errors.New("VPN 服务器未返回有效的改密 CSRF 令牌，未提交新密码")
	}
	min, _ := strconv.Atoi(fields["MINLEN"])
	message := fields["PWD_MSG"]
	if message == "" {
		message = fields["PWD.MSG"]
	}
	return PasswordPolicy{Message: message, MinLength: min, csrf: fields["CSRF_RAND_CODE"]}, nil
}

// ChangePassword submits once. A transport error has an uncertain outcome and
// must not cause an automatic retry. All sessions are discarded afterwards.
func (c *Client) ChangePassword(ctx context.Context, policy PasswordPolicy, oldPassword, newPassword string) error {
	if c.passwordSession == "" {
		return errors.New("no pending password change")
	}
	if oldPassword == "" {
		return errors.New("original password must not be empty")
	}
	if newPassword == "" {
		return errors.New("new password must not be empty")
	}
	c.session = c.passwordSession
	defer func() { c.session = ""; c.passwordSession = ""; c.passwordCode = 0 }()
	// The official SDK common request layer adds apiversion=1 to every
	// server API request; the endpoint wrapper alone does not show it.
	// Both official password views explicitly pass apitype=0 (including
	// policy retrieval); omitting it selects a different gateway behavior.
	fields, err := c.request(ctx, "POST", "/por/changepwd.csp?cknote=0&apiversion=1", url.Values{"apitype": {"0"}, "pripsw": {oldPassword}, "newpsw": {newPassword}, "svpn_req_randcode": {policy.csrf}})
	if err != nil {
		return fmt.Errorf("password change outcome unknown; verify the new password before retrying: %w", err)
	}
	code, parseErr := strconv.Atoi(fields["ErrorCode"])
	if parseErr != nil {
		return errors.New("password change outcome unknown: response has no valid ErrorCode; verify the new password before retrying")
	}
	if code != 1 {
		return fmt.Errorf("VPN server rejected password change: ErrorCode=%d (%s), PswMask=%s", code, passwordChangeReason(code), passwordMask(fields["PswMask"]))
	}
	if mask := fields["PswMask"]; mask != "" && mask != "0" {
		return fmt.Errorf("VPN server rejected the new password policy: PswMask=%s; password change was not confirmed", passwordMask(mask))
	}
	return nil
}

// Numeric codes and local descriptions avoid leaking echoed passwords, cookies
// or terminal escape sequences from arbitrary server Message fields.
func passwordMask(value string) string {
	if value == "" {
		return "absent"
	}
	n, err := strconv.Atoi(value)
	if err != nil {
		return "invalid"
	}
	return strconv.Itoa(n)
}

// Meanings verified against official Web/common/map.js and
// Web/jssdk/common/errcode.js.
func passwordChangeReason(code int) string {
	switch code {
	case 20237:
		return "account type does not allow password changes"
	case 20238:
		return "cannot retrieve user information"
	case 20239:
		return "original password is incorrect"
	case 20240:
		return "cannot update user information; server may be busy"
	case 20241:
		return "session has not passed password authentication"
	case 20242:
		return "new password is too short"
	case 20243:
		return "new password contains the username"
	case 20244:
		return "new password must contain a digit"
	case 20245:
		return "new password must contain a letter"
	case 20246:
		return "new password must contain a special character"
	case 20247:
		return "new password must differ from the original password"
	case 20248:
		return "account has no permission to change password"
	case 20250:
		return "new password violates the VPN server policy"
	default:
		return "unrecognized VPN server error; no automatic retry"
	}
}
