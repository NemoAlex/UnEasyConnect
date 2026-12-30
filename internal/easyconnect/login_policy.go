package easyconnect

import "errors"

// ErrCaptchaInterrupted prevents unattended replay after the gateway has
// rejected the original password and requested another user action.
var ErrCaptchaInterrupted = errors.New("EasyConnect 补充图形验证码未完成，请手动连接")

// A gateway may enable RndImg after a rejected password. Do not allow a
// generic failure, lockout, or conflicting success to trigger another POST.
func newCaptchaRequired(reply map[string]string) bool {
	if reply["Result"] == "1" || hasNextAuth(reply) {
		return false
	}
	switch reply["ErrorCode"] {
	case "20041", "20043", "20053", "20023":
		return true
	case "", "20004", "20009":
		return reply["RndImg"] == "1" && (reply["Result"] == "0" || reply["ErrorCode"] != "")
	}
	return false
}

// Use the numeric protocol result only. Gateway messages can contain
// private account, session or infrastructure details.
func loginPolicyError(code string) error {
	switch code {
	case "20004", "20009":
		return errors.New("EasyConnect 用户名或密码错误，请核对登录信息")
	case "20005":
		return errors.New("EasyConnect 当前不在允许登录的时间段内")
	case "20006":
		return errors.New("EasyConnect 账号已过期，请联系管理员")
	case "20007":
		return errors.New("EasyConnect 账号已被禁用，请联系管理员")
	case "20018":
		return errors.New("EasyConnect VPN 服务器在线人数已达授权上限，请稍后再试")
	case "20019", "20226":
		return errors.New("EasyConnect 用户组并发连接数已达上限，请稍后再试")
	case "20020", "20042", "20266":
		return errors.New("EasyConnect 账号已被锁定，请等待解锁或联系管理员")
	case "20023":
		return errors.New("EasyConnect 图形验证码错误或已过期，请重新连接")
	case "20040":
		return errors.New("EasyConnect 当前 IP 已被锁定，请等待解锁或联系管理员")
	case "20041", "20043", "20053":
		return errors.New("EasyConnect VPN 服务器已启用图形验证码，请核对账号密码后手动连接")
	case "20048":
		return errors.New("EasyConnect 账号不符合 VPN 服务器登录策略，请联系管理员")
	case "20257":
		return errors.New("EasyConnect 账号已在线，VPN 服务器不允许重复登录，请先断开原连接")
	case "20268":
		return errors.New("EasyConnect 验证码已过期，请重新获取")
	}
	return nil
}
