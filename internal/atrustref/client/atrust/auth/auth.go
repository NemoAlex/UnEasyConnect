package auth

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	mathrand "math/rand"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"runtime"
	"sync/atomic"
	"time"

	"uneasyconnect/internal/atrustref/client"
	"uneasyconnect/internal/atrustref/client/authchallenge"
	"uneasyconnect/internal/atrustref/log"
	"uneasyconnect/internal/atrustspa"
	"uneasyconnect/internal/browserlogin"
	diag "uneasyconnect/internal/diagnostic"
	"uneasyconnect/internal/protocol"
)

const (
	UserAgent    = "UnEasyConnect (" + runtime.GOOS + "; " + runtime.GOARCH + ") SPCClientType"
	maxAttempts  = 5
	maxAuthSteps = 8
)

var sharedParams = url.Values{
	"clientType": {"SDPClient"},
	"platform":   {clientPlatform},
	"lang":       {"en-US"},
}

func WithSharedParams(extra url.Values) url.Values {
	combined := make(url.Values, len(sharedParams)+len(extra))
	for k, v := range sharedParams {
		combined[k] = append([]string(nil), v...)
	}

	for k, v := range extra {
		for _, val := range v {
			// notice: not Add()
			combined.Set(k, val)
		}
	}

	return combined
}

type Cookie struct {
	Host   string `json:"host"`
	Scheme string `json:"scheme"`
	Name   string `json:"name"`
	Value  string `json:"value"`
}

type ClientAuthData struct {
	Cookies           []Cookie        `json:"cookies"`
	DeviceID          string          `json:"device_id"`
	ServerVersionInfo json.RawMessage `json:"server_version_info,omitempty"`
}

type ServerVersionInfo struct {
	Code int `json:"code"`
	Data struct {
		Capacities struct {
			ZeroRTT struct {
				Version string `json:"version"`
			} `json:"zeroRTT"`
		} `json:"capacities"`
		Options struct {
			Tun0RTT struct {
				Enable bool `json:"enable"`
			} `json:"tun0rtt"`
		} `json:"options"`
	} `json:"data"`
}

func ParseServerVersionInfo(data []byte) (ServerVersionInfo, error) {
	var info ServerVersionInfo
	if err := json.Unmarshal(data, &info); err != nil {
		return info, fmt.Errorf("failed to parse aTrust server manifest: %w", err)
	}
	if info.Code != 0 {
		return info, fmt.Errorf("aTrust server manifest failed with code %d", info.Code)
	}
	return info, nil
}

func (i ServerVersionInfo) TCPTunnelZeroRTT() bool {
	return i.Data.Capacities.ZeroRTT.Version != "" && i.Data.Options.Tun0RTT.Enable
}

type Session struct {
	reusedLogin     bool
	spaEnabled      bool
	activation      *spaActivation
	gatewayPins     protocol.Fingerprints
	ctx             context.Context
	client          *http.Client
	jar             *gatewayCookieJar
	cookieTrace     cookieTrace
	gatewayLocal    atomic.Pointer[net.TCPAddr]
	deviceID        string
	loginEnvReady   bool // Current authConfig has a verified peer and signing context.
	signKey         []byte
	tunnelKey       string // Verified login context, never serialized.
	username        string
	qrLogin         bool
	totpSecret      string
	totpProvider    func(context.Context) (string, error)
	nonInteractive  bool
	allowWebCaptcha bool
	allowRadius     bool

	deviceUnbindSent bool
	deviceApplySent  bool

	baseHost string
	baseURL  string

	rid            string
	csrfToken      string
	pubKey         string
	pubKeyExp      string
	antiReplayRand string
	envTicket      string

	captchaType    string
	nextStep       authStep
	passwordChange *PasswordChange
	certificate    *tls.Certificate
	verifyCode     string
	certPort       string

	response         map[string]json.RawMessage
	challengeHandler authchallenge.Handler
}

func NewSession(server string, tlsKeyLogWriter io.Writer, dialContext ...client.DialContextFunc) *Session {
	return NewSessionContext(context.Background(), server, tlsKeyLogWriter, dialContext...)
}

func NewSessionContext(ctx context.Context, server string, tlsKeyLogWriter io.Writer, dialContext ...client.DialContextFunc) *Session {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
			KeyLogWriter:       tlsKeyLogWriter,
		},
	}
	if len(dialContext) > 0 && dialContext[0] != nil {
		tr.DialContext = dialContext[0]
	}
	jar := newGatewayCookieJar(server)
	httpClient := &http.Client{Transport: tr, Jar: jar, Timeout: 20 * time.Second}

	return &Session{
		ctx:      ctx,
		client:   httpClient,
		jar:      jar,
		baseHost: server,
		baseURL:  "https://" + server,
		rid:      base64.StdEncoding.EncodeToString([]byte(server)),
		response: make(map[string]json.RawMessage),
	}
}

// SetDeviceID configures the device identifier ahead of pre-login discovery
// requests such as GetAuthInfoList so antiMITMRequest can include mobileId.
func (s *Session) SetDeviceID(deviceID string) {
	s.deviceID = deviceID
}

// SetStoredCookies installs scoped cookies once the login domain is known.
func (s *Session) SetStoredCookies(cookies []StoredCookie) {
	if s.jar != nil {
		s.jar.Load(cookies)
	}
}

// UnrevokedCookies preserves only original values on authentication failure.
func (s *Session) UnrevokedCookies(original []StoredCookie) []StoredCookie {
	if s.jar == nil || len(original) == 0 {
		return original
	}
	return s.jar.unrevoked(original)
}

// StoredCookies returns non-session-auth gateway cookies tracked for this
// session. When persistentOnly is true, session-only cookies are omitted.
func (s *Session) StoredCookies(persistentOnly bool) []StoredCookie {
	if s.jar == nil {
		return nil
	}
	return s.jar.Export(persistentOnly)
}

func (s *Session) request(req *http.Request) (*http.Response, error) {
	return s.requestWithClient(s.client, req)
}

func (s *Session) requestWithClient(client *http.Client, req *http.Request) (*http.Response, error) {
	// Remember the actual gateway socket, including reused connections and
	// custom dialers. A separate route probe could choose a different interface.
	if req.URL.Host == s.baseHost {
		trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
			addr, _ := info.Conn.LocalAddr().(*net.TCPAddr)
			s.gatewayLocal.Store(addr)
		}}
		req = req.WithContext(httptrace.WithClientTrace(req.Context(), trace))
	}
	ctx, cancel := context.WithCancel(req.Context())
	stop := context.AfterFunc(s.ctx, cancel)

	var peer atomic.Pointer[tls.ConnectionState]
	if tr, ok := client.Transport.(*http.Transport); ok && tr.DialTLSContext != nil {
		ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { peer.Store(atrustspa.State(info.Conn)) }})
	}
	resp, err := diag.Do(s.ctx, client, req.WithContext(ctx))
	s.traceCookies(resp)
	if resp != nil && resp.TLS == nil {
		resp.TLS = peer.Load()
	}
	if err != nil {
		stop()
		cancel()
		return nil, err
	}

	resp.Body = &releaseOnClose{ReadCloser: resp.Body, release: func() { stop(); cancel() }}
	return resp, nil
}

type releaseOnClose struct {
	io.ReadCloser
	release func()
}

func (b *releaseOnClose) Close() error {
	err := b.ReadCloser.Close()
	b.release()
	return err
}

type AuthInfo struct {
	providerConfigs
	scan            *browserlogin.Scan
	providerSource  string
	providerProblem string
	LoginDomain     string `json:"loginDomain"`
	AuthID          string `json:"authId"`
	AuthType        string `json:"authType"`
	AuthName        string `json:"authName"`
	SubType         string `json:"subType"`
	LoginURL        string `json:"loginUrl"`
}

type PasswordChange struct {
	Old    string
	Prompt func(PasswordPolicy) (username, password string, err error)
	Saved  func(username, password string)
}
type LoginOptions struct {
	OnAuthInfo       func([]AuthInfo)
	SelectedAuthID   *string // nil when no discovery was performed. An empty ID must still match.
	CaptchaType      string
	PasswordChange   *PasswordChange
	Certificate      *tls.Certificate
	DeviceID         string
	Cookies          []Cookie
	TOTPSecret       string
	TOTPProvider     func(context.Context) (string, error)
	NonInteractive   bool
	AllowWebCaptcha  bool
	AllowRadius      bool
	ChallengeHandler authchallenge.Handler
}

type LoginResult struct {
	Reused   bool // No proof that the requested domain was used.
	Username string
	SID      string
	Cookies  []Cookie
}

type LoginMethod interface {
	AuthType() string
	LoginDomain() string
	login(*Session, AuthInfo) error
}

func (s *Session) randSdpId(n ...int) string {
	length := 8
	if len(n) > 0 {
		length = n[0]
	}
	hexes := make([]byte, length)
	for i := 0; i < length; i++ {
		hexes[i] = "0123456789abcdef"[mathrand.Intn(16)]
	}
	return string(hexes)
}

func (s *Session) withGraphCheckCode(process func(string) (int, error), graphCodeFile string) error {
	graphCheckCodeEnable, err := process("")
	if err != nil {
		return err
	}

	for attempt := 1; graphCheckCodeEnable == 1 && attempt <= maxAttempts; {
		if s.nonInteractive && !s.allowWebCaptcha {
			return fmt.Errorf("aTrust 需要图片验证码，请手动连接")
		}
		if attempt > 1 {
			log.Printf("Captcha attempt %d/%d", attempt, maxAttempts)
		}

		imgData, err := s.checkCode()
		if err != nil {
			return err
		}

		_, _, err = s.authConfig(false, true)
		if err != nil {
			return err
		}

		graphCheckCode, err := s.promptGraphCode(imgData, graphCodeFile)
		if errors.Is(err, protocol.ErrRefreshCaptcha) {
			continue
		}
		if err != nil {
			return fmt.Errorf("complete aTrust captcha challenge: %w", err)
		}
		if err := s.ctx.Err(); err != nil {
			return err
		}
		graphCheckCodeEnable, err = process(graphCheckCode)
		if err != nil {
			return err
		}

		if graphCheckCodeEnable == 0 {
			return nil
		}

		log.Printf("Captcha verification failed (attempt %d/%d), retrying with new captcha...", attempt, maxAttempts)
		attempt++
	}

	if graphCheckCodeEnable != 0 {
		return fmt.Errorf("captcha verification failed after %d attempts", maxAttempts)
	}
	return nil
}

func (s *Session) GetAuthInfoList() ([]AuthInfo, error) {
	_, list, err := s.authConfig(false, true)
	return list, err
}

func (s *Session) continueAuth(step authStep) error {
	s.deviceUnbindSent, s.deviceApplySent = false, false
	var taskID, actionType string
	for attempt := 0; ; attempt++ {
		diag.Printf(s.ctx, "atrust.step n=%d service=%s options=%d report_env=%t", attempt+1, diag.Endpoint(step.Service), len(step.Options), step.ReportEnv)
		log.DebugPrintf("Continue authentication: service=%s smsMode=%d", step.Service, step.SMSMode)

		if step.ReportEnv {
			if err := s.reportEnv(step.Ticket); err != nil {
				return err
			}
		}
		if step.Service == "" {
			return nil
		}
		if attempt >= maxAuthSteps {
			return fmt.Errorf("authentication chain exceeded %d steps", maxAuthSteps)
		}
		if step.TaskID != "" && step.TaskID != taskID {
			actionType = ""
		}
		if step.ActionType != "" {
			actionType = step.ActionType
		} else {
			step.ActionType = actionType
		}
		if step.TaskID != "" {
			taskID = step.TaskID
		} else {
			step.TaskID = taskID
		}
		if step.Nonce != "" {
			s.antiReplayRand = step.Nonce
		}
		var err error
		if len(step.Options) > 1 {
			step, err = s.chooseSecondary(step)
			if err != nil {
				return err
			}
		}
		if s.nonInteractive {
			switch step.Service {
			case "auth/sms", "auth/customSms":
				return fmt.Errorf("aTrust 短信验证需要交互式终端或桌面版")
			case "auth/radius", "auth/challenge":
				if !s.allowRadius {
					return fmt.Errorf("aTrust 需要 RADIUS 口令，请手动连接")
				}
			case "auth/https":
				return fmt.Errorf("aTrust 需要自定义令牌，请手动连接")
			}
		}
		switch step.Service {
		case "auth/modifyPwd":
			step, err = s.modifyPassword(step.PasswordPolicy)
		case "auth/testDevice":
			step, err = s.testDevice()
		case "auth/alert":
			step, err = s.confirmAlert(step)
		case "auth/secondaryCert":
			step, err = s.authenticateCertificate("", true)
		case "auth/authCheck":
			step, err = s.authCheck()
		case "auth/sms":
			step, err = s.completeSMS(step)
		case "auth/customSms":
			step, err = s.completeCustomSMS(step)
		case "auth/totp":
			step, err = s.completeTOTP(step)
		case "auth/radius", "auth/challenge":
			step, err = s.completeRadius(step)
		case "auth/https":
			step, err = s.completeCustomToken(step)
		case "auth/accessCheck":
			step, err = s.accessCheck()
		case "user/preEnhancedAuth":
			step, err = s.completeEnhancedAuth(step)
		case "auth/bindAuthDevice":
			step, err = s.bindAuthDevice()
		case "auth/token":
			return fmt.Errorf("unsupported or ambiguous aTrust token authentication type")
		default:
			return fmt.Errorf("unsupported next authentication service: %s", step.Service)
		}
		if err != nil {
			return err
		}
	}

}

func (s *Session) completeSMS(step authStep) (authStep, error) {
	switch step.SMSMode {
	case smsWithAuthID:
		// HITSZ-style gateways refresh the ticket-bearing auth config before
		// querying the phone number and sending the SMS.
		if _, _, err := s.authConfig(true, true); err != nil {
			return authStep{}, err
		}
	case smsWithoutAuthID:
		// SARI-style gateways refresh auth config after sending the SMS.
	default:
		return authStep{}, fmt.Errorf("unknown SMS authentication mode")
	}

	phones, err := s.phoneNumber(step.AuthID)
	if err != nil {
		log.Println("Could not query SMS phone number")
	}
	if err := s.authSms(step); err != nil {
		return authStep{}, err
	}

	if step.SMSMode == smsWithoutAuthID {
		if _, _, err := s.authConfig(true, true); err != nil {
			return authStep{}, err
		}
	}

	var recipient string
	if len(phones) == 1 {
		recipient = protocol.MaskPhone(phones[0])
	}
	return s.smsCheckCode(step, recipient)
}

func (s *Session) Login(method LoginMethod, opts LoginOptions) (LoginResult, error) {
	s.tunnelKey = ""
	if len(opts.Cookies) > 0 {
		for _, cookie := range opts.Cookies {
			c := &http.Cookie{
				Name:  cookie.Name,
				Value: cookie.Value,
			}
			s.client.Jar.SetCookies(&url.URL{Host: cookie.Host, Scheme: cookie.Scheme}, []*http.Cookie{c})
		}
	}

	s.deviceID = opts.DeviceID
	s.totpSecret = opts.TOTPSecret
	s.totpProvider = opts.TOTPProvider
	s.captchaType = opts.CaptchaType
	s.nonInteractive = opts.NonInteractive
	s.allowWebCaptcha = opts.AllowWebCaptcha
	s.allowRadius = opts.AllowRadius && opts.ChallengeHandler != nil
	s.passwordChange = opts.PasswordChange
	defer func() {
		s.passwordChange = nil
		if s.qrLogin {
			s.qrLogin = false
			s.username = ""
			s.nextStep = authStep{}
		}
	}()
	s.certificate = opts.Certificate
	s.challengeHandler = opts.ChallengeHandler
	if s.challengeHandler == nil {
		s.challengeHandler = authchallenge.NewCLIHandler(authchallenge.CLIOptions{})
	}

	s.reusedLogin = false
	isLogin, authInfoList, err := s.authConfig(false, true)
	if err != nil {
		return LoginResult{}, err
	}
	if opts.OnAuthInfo != nil {
		opts.OnAuthInfo(authInfoList)
	}
	if isLogin == 1 {
		log.Println("Already logged in")
		username, err := s.onlineInfo()
		if err != nil {
			return LoginResult{}, err
		}
		sid, cookies := sessionCookies(s)
		if sid == "" {
			return LoginResult{}, ErrSessionInvalid
		}
		return LoginResult{
			Reused:   true,
			Username: username,
			SID:      sid,
			Cookies:  cookies,
		}, nil
	}

	if method == nil {
		return LoginResult{}, fmt.Errorf("login method is nil, but user is not logged in")
	}
	if _, ok := method.(Handoff); ok {
		authInfoList = []AuthInfo{{AuthType: method.AuthType()}}
	}
	var foundAuthInfo *AuthInfo
	var entryErr error
	// Explicit callbacks from library callers do not require an entry URL.
	needsURL := false
	switch m := method.(type) {
	case CASLogin:
		needsURL = m.Ticket == ""
	case OAuthLogin, ProviderLogin:
		needsURL = true
	case HTTPSOauth2Login:
		needsURL = m.Code == "" && m.Callback == ""
	}
	for _, authInfo := range authInfoList {
		if authInfo.AuthType == method.AuthType() && authInfo.LoginDomain == method.LoginDomain() {
			if opts.SelectedAuthID != nil && authInfo.AuthID != *opts.SelectedAuthID {
				continue
			}
			if err := authInfo.ExternalLoginError(); needsURL && err != nil {
				entryErr = err
				continue
			}
			if foundAuthInfo != nil {
				return LoginResult{}, errors.New("aTrust 登录入口不唯一，请重新检测 VPN 服务器")
			}
			foundAuthInfo = &authInfo
			if !needsURL {
				break
			}
		}
	}
	if foundAuthInfo == nil {
		if needsURL && entryErr == nil {
			diag.Printf(s.ctx, "atrust.selection method=%s result=not_found", diag.Endpoint(method.AuthType()))
			return LoginResult{}, errors.New("未找到所选的 aTrust 登录入口，请重新检测 VPN 服务器并核对认证域")
		}
		if entryErr != nil {
			return LoginResult{}, entryErr
		}

		return LoginResult{}, fmt.Errorf("auth type/login domain combination not found: auth type: %s, login domain: %s", method.AuthType(), method.LoginDomain())
	}

	diag.Printf(s.ctx, "atrust.login method=%s", diag.Endpoint(method.AuthType()))
	err = method.login(s, *foundAuthInfo)
	if err != nil {
		return LoginResult{}, err
	}

	err = s.continueAuth(s.nextStep)
	if err != nil {
		return LoginResult{}, err
	}

	username, err := s.onlineInfo()
	if err != nil {
		return LoginResult{}, err
	}

	sid, cookies := sessionCookies(s)
	if sid == "" {
		return LoginResult{}, ErrSessionInvalid
	}
	return LoginResult{
		Reused:   s.reusedLogin,
		Username: username,
		SID:      sid,
		Cookies:  cookies,
	}, nil
}

func sessionCookies(s *Session) (string, []Cookie) {
	cookies := make([]Cookie, 0)
	sid := ""
	for _, cookie := range s.client.Jar.Cookies(&url.URL{Host: s.baseHost, Scheme: "https"}) {
		if cookie.Name == "sid" {
			sid = cookie.Value
		}
		cookies = append(cookies, Cookie{
			Host:   s.baseHost,
			Scheme: "https",
			Name:   cookie.Name,
			Value:  cookie.Value,
		})
	}
	return sid, cookies
}

// ConfigureTLS installs the caller certificate policy before authentication.
func (s *Session) ConfigureTLS(config *tls.Config, pins protocol.Fingerprints) {
	s.gatewayPins = maps.Clone(pins)
	if config != nil {
		s.client.Transport.(*http.Transport).TLSClientConfig = config.Clone()
	}
	s.client.CheckRedirect = func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }
}
func (s *Session) EnableSPA(host string) {
	s.spaEnabled = true
	atrustspa.ConfigureHTTP(s.client.Transport.(*http.Transport), host)
}
func (s *Session) Close() { s.client.CloseIdleConnections() }
