package easyconnect

import (
	"bytes"
	"cmp"
	"context"
	"encoding/xml"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// SMSResendStatus contains only local messages. Disabled applies to sending,
// never to submitting a code that the user already has.
type SMSResendStatus struct {
	Message      string
	RetryAt      time.Time
	Disabled     bool
	RequiresSend bool // A different or newly bound recipient needs a confirmed send first.
}

// Share the limit across all additional authentication steps of one login.
type smsResends struct {
	recipient smsRecipient
	attempts  int
	status    SMSResendStatus
}

const maxSMSResends = 3

// A bound number is always addressed by its original zero-based index.
// Only a manually entered number may be sent to the first-binding endpoint.
type smsRecipient struct {
	index int
	phone string
}

func (c *Client) smsDestination(ctx context.Context, cfg map[string]string) (smsRecipient, string, bool, error) {
	raw, present := cfg["USER_PHONE"]
	if c.allowBindSMS && raw == "" && (cfg["ErrorCode"] == "20016" || present && cfg["ErrorCode"] == "1") {
		phone, err := c.answer(ctx, Challenge{Kind: "bind-phone"})
		if err != nil {
			return smsRecipient{}, "", false, err
		}
		digits := strings.TrimPrefix(phone, "+")
		if len(digits) < 6 || len(digits) > 15 || strings.Trim(digits, "0123456789") != "" {
			return smsRecipient{}, "", false, errors.New("请输入有效的手机号码")
		}
		return smsRecipient{phone: phone}, MaskPhone(phone), true, nil
	}
	if cfg["ErrorCode"] != "1" || raw == "" || strings.Count(raw, ";") >= 32 {
		return smsRecipient{}, "", false, nil
	}
	phones := strings.Split(raw, ";")
	current, err := strconv.Atoi(cmp.Or(cfg["CURRENT_PHONE"], "0"))
	if err != nil || current < 0 || current >= len(phones) {
		return smsRecipient{}, "", false, nil
	}
	for i, v := range phones {
		phones[i] = MaskPhone(v)
		if phones[i] == "" {
			return smsRecipient{}, "", false, nil
		}
	}
	if len(phones) == 1 {
		return smsRecipient{}, phones[0], false, nil
	}
	if cfg["CURRENT_PHONE"] == "" {
		current = -1
	}
	choices := append([]string(nil), phones...)
	if current >= 0 {
		choices[current] += "（当前）"
	}
	v, err := c.answer(ctx, Challenge{Kind: "sms-phone", Required: 1, Choices: choices})
	if err != nil {
		return smsRecipient{}, "", false, err
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > len(phones) {
		return smsRecipient{}, "", false, errors.New("无效的短信接收号码选项")
	}
	return smsRecipient{index: n - 1}, phones[n-1], n-1 != current, nil
}

// Only use an unambiguous Auth response for the optional send action. The
// existing input-only path also accepts older, unstructured login pages.
func smsAuthFields(body []byte) map[string]string {
	var reply struct {
		XMLName xml.Name `xml:"Auth"`
		Fields  []struct {
			XMLName xml.Name
			Value   string `xml:",chardata"`
		} `xml:",any"`
	}
	dec := xml.NewDecoder(bytes.NewReader(body))
	if dec.Decode(&reply) != nil || len(bytes.TrimSpace(body[dec.InputOffset():])) != 0 {
		return nil
	}
	fields := make(map[string]string)
	for _, f := range reply.Fields {
		name := f.XMLName.Local
		if _, ok := fields[name]; ok {
			return nil
		}
		fields[name] = strings.TrimSpace(f.Value)
	}
	return fields
}

func smsInterval(value string) time.Duration {
	seconds, err := strconv.ParseUint(value, 10, 32)
	if err != nil {
		return 0
	}
	return time.Duration(seconds) * time.Second
}

func (c *Client) authenticateSMS(ctx context.Context, previous map[string]string, sends *smsResends) ([]byte, error) {
	if c.nonInteractive {
		return nil, errors.New("SMS authentication required; reconnect manually")
	}
	if c.disableSMS || c.challenge == nil {
		return nil, errors.New("EasyConnect 短信验证需要交互式终端，请手动连接")
	}
	if !validSession(c.session) {
		return nil, errors.New("EasyConnect 短信验证会话无效，请重新连接")
	}
	// additionalAuth has already identified an SMS step. Its preceding
	// response may use NEXT_ACTION (2), RELOGIN (20021), or omit the code.
	switch previous["ErrorCode"] {
	case "", "1", "2", "20021":
	default:
		return nil, errors.New("EasyConnect 上一步认证未通过，无法进行短信验证")
	}
	body, err := c.requestRaw(ctx, "POST", "/por/login_sms.csp?apiversion=1", nil)
	if err != nil {
		return nil, err
	}
	cfg := smsAuthFields(body)
	if err := loginPolicyError(cfg["ErrorCode"]); err != nil {
		return nil, err
	}
	unbound := cfg["ErrorCode"] == "20016" && cfg["USER_PHONE"] == ""
	if unbound && !c.allowBindSMS {
		return nil, errors.New("网关未绑定短信接收号码，请联系管理员")
	}
	if !unbound && cfg["ErrorCode"] != "" && cfg["ErrorCode"] != "1" {
		return nil, errors.New("网关拒绝了 EasyConnect 短信验证请求，请检查网关设置")
	}
	text := string(body)
	if _, hasPhone := cfg["USER_PHONE"]; !hasPhone && !unbound && !strings.Contains(text, "验证码已发送到您的手机") && !strings.Contains(text, "请输入验证码：") && !strings.Contains(text, "<USER_PHONE>") {
		return nil, errors.New("无法获取 EasyConnect 短信验证信息，请检查网关设置")
	}
	ch := Challenge{Kind: "sms", Recipient: MaskPhone(cfg["USER_PHONE"])}
	if cfg == nil && strings.Count(text, "<USER_PHONE>") == 1 {
		legacy, _ := parseXML(body)
		ch.Recipient = MaskPhone(legacy["USER_PHONE"])
	}
	if err := c.updateAuthSession(cfg); err != nil {
		return nil, err
	}
	if cfg["IS_IN_PERIOD"] == "1" {
		ch.SMSStatus.Message = "可输入此前收到的有效验证码"
	}
	var code string
	target, recipient, needSend, err := c.smsDestination(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if recipient != "" {
		ch.Recipient = recipient
		sends.recipient = target
		sends.status.RequiresSend = needSend
		if needSend {
			if sends.status.Disabled {
				return nil, errors.New("当前无法向该号码发送验证码，请重新登录")
			}
			ch.SMSStatus.Message = "请先向所选号码发送验证码。"
			if target.phone != "" {
				ch.SMSStatus.Message = "验证通过后，网关会绑定此手机号。请先发送验证码。"
			}
		}
		wait := smsInterval(cmp.Or(cfg["SmsSendInterval"], previous["SmsSendInterval"]))
		if wait > 0 && time.Until(sends.status.RetryAt) < wait {
			sends.status.RetryAt = time.Now().Add(wait)
		}
		if !sends.status.Disabled {
			sends.status.Message = ch.SMSStatus.Message
		}
		code, err = c.answerSMS(ctx, ch, sends)
	} else {
		code, err = c.answer(ctx, ch)
	}
	if err != nil {
		return nil, err
	}
	path := "/por/login_sms1.csp?apiversion=1"
	if target.phone != "" {
		path = "/por/login_sms2.csp?apiversion=1"
	}
	return c.requestRaw(ctx, "POST", path, url.Values{"svpn_inputsms": {code}})
}

func (c *Client) answerSMS(ctx context.Context, ch Challenge, sends *smsResends) (string, error) {
	sendCtx, cancel := context.WithCancel(ctx)
	var mu sync.Mutex
	var terminal error
	ch.SMSStatus = sends.status
	ch.ResendSMS = func() (SMSResendStatus, error) {
		if !mu.TryLock() {
			return SMSResendStatus{Message: "正在请求发送短信"}, nil
		}
		defer mu.Unlock()
		if err := sendCtx.Err(); err != nil {
			return SMSResendStatus{}, err
		}
		if terminal != nil || sends.status.Disabled || time.Now().Before(sends.status.RetryAt) {
			return sends.status, terminal
		}
		sends.attempts++
		status, confirmed, err := c.sendSMS(sendCtx, sends.recipient)
		status.RequiresSend = sends.status.RequiresSend && !confirmed
		sends.status, terminal = status, err
		if sends.attempts >= maxSMSResends && !sends.status.Disabled && terminal == nil {
			sends.status.Disabled = true
			sends.status.Message += "。已达本次登录重发上限"
		}
		return sends.status, terminal
	}
	code, err := c.answer(ctx, ch)
	// Revoke even a retained callback and finish any pending session rotation
	// before the verification POST or login cleanup can touch c.session.
	cancel()
	mu.Lock()
	defer mu.Unlock()
	if err != nil {
		return "", err
	}
	if terminal == nil && sends.status.RequiresSend {
		return "", errors.New("尚未向该号码发送验证码，请重新选择号码并发送")
	}
	return code, terminal
}

// Never replay this POST: a timeout or a lost reply can still mean delivery.
func (c *Client) sendSMS(ctx context.Context, target smsRecipient) (SMSResendStatus, bool, error) {
	path := "/por/post_sms.csp?apiversion=1"
	if target.phone != "" {
		path = "/por/get_sms.csp?apiversion=1"
	}
	confirmed := false
	body, err := c.requestRaw(ctx, "POST", path, url.Values{
		"phone_number": {target.phone}, "phone_index": {strconv.Itoa(target.index)},
	})
	if ctx.Err() != nil {
		return SMSResendStatus{}, false, ctx.Err()
	}
	const unknown = "无法确认发送结果，请先检查手机短信"
	const failed = "短信发送失败，请稍后重试"
	unsupported := SMSResendStatus{Message: "当前网关不支持主动重发", Disabled: true}
	expired := errors.New("EasyConnect 短信验证会话已失效，请重新连接")
	message := unknown
	var wait time.Duration
	var status *HTTPStatusError
	if errors.As(err, &status) {
		wait = status.retryAfter
		switch status.Status {
		case http.StatusUnauthorized:
			return SMSResendStatus{}, false, expired
		case http.StatusForbidden:
			return SMSResendStatus{Message: "网关不允许重新发送短信", Disabled: true}, false, nil
		case http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusNotImplemented:
			return unsupported, false, nil
		case http.StatusTooManyRequests:
			message = "发送过于频繁，请稍后重试"
		}
	} else if err == nil {
		fields := smsAuthFields(body)
		if err := loginPolicyError(fields["ErrorCode"]); err != nil {
			return SMSResendStatus{}, false, err
		}
		wait = smsInterval(fields["SmsSendInterval"])
		if wait == 0 {
			wait = smsInterval(fields["SmsIsStillValid"])
		}
		switch fields["ErrorCode"] {
		case "1":
			if err := c.updateAuthSession(fields); err != nil {
				return SMSResendStatus{}, false, expired
			}
			confirmed = true
			message = "已请求发送，请留意手机短信"
		case "20014":
			return SMSResendStatus{}, false, expired
		case "20017":
			return unsupported, false, nil
		case "20054", "20055":
			return SMSResendStatus{Message: "手机号无效或与网关记录不符，请重新连接", Disabled: true}, false, nil
		case "20016":
			return SMSResendStatus{Message: "未绑定接收号码，请联系管理员", Disabled: true}, false, nil
		case "": // Unknown reply, never infer success from HTTP 200 or gateway text.
		default:
			message = failed
		}
	}
	if wait <= 0 {
		wait = time.Minute
	}
	return SMSResendStatus{Message: message, RetryAt: time.Now().Add(wait)}, confirmed, nil
}
