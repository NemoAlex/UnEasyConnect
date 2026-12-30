// Package diagnostic records shareable connection events. Never pass raw
// errors, headers, request/response bodies, URLs or config values to Printf.
package diagnostic

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"runtime"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

type sinkKey struct{}
type versionKey struct{}
type traceKey struct{}
type trace struct {
	id   uint64
	emit func(string)
}

var next atomic.Uint64

// WithSink routes only structured events. Regular application output is never
// interpreted as a diagnostic, even when it contains the string "[DEBUG]".
func WithSink(ctx context.Context, emit func(string)) context.Context {
	return context.WithValue(ctx, sinkKey{}, emit)
}

// WithVersion supplies the application's version independently of the Go module version.
func WithVersion(ctx context.Context, version string) context.Context {
	return context.WithValue(ctx, versionKey{}, version)
}

// Version returns the application version supplied by the CLI or desktop.
// Diagnostic build metadata such as the VCS revision stays local.
func Version(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	version, _ := ctx.Value(versionKey{}).(string)
	return version
}

func Start(ctx context.Context, protocol string) context.Context {
	emit, _ := ctx.Value(sinkKey{}).(func(string))
	if emit == nil {
		return ctx
	}
	t := &trace{id: next.Add(1), emit: emit}
	ctx = context.WithValue(ctx, traceKey{}, t)
	// A failed config load may have left an unvalidated value in protocol.
	switch protocol {
	case "easyconnect", "atrust", "topsec", "ssh":
	default:
		protocol = "unknown"
	}
	version := Version(ctx)
	build := "dev"
	if info, ok := debug.ReadBuildInfo(); ok {
		if v := info.Main.Version; v != "" && v != "(devel)" {
			build = v
		}
		for _, s := range info.Settings {
			if s.Key == "vcs.revision" {
				build += "@" + s.Value[:min(12, len(s.Value))]
			}
		}
	}
	if version == "" {
		version = build
	}
	Printf(ctx, "session.start version=%s os=%s arch=%s protocol=%s go=%s build=%s", version, runtime.GOOS, runtime.GOARCH, protocol, runtime.Version(), build)
	return ctx
}

// Enabled lets callers skip collecting metadata when no trace is active.
func Enabled(ctx context.Context) bool {
	return ctx != nil && ctx.Value(traceKey{}) != nil
}

// Printf accepts constant labels, counts, locally defined enums and parsed
// network addresses, prefixes and ports. Never pass a raw URL or credentials.
func Printf(ctx context.Context, format string, args ...any) {
	if ctx == nil {
		return
	}
	t, _ := ctx.Value(traceKey{}).(*trace)
	if t == nil {
		return
	}
	t.emit(fmt.Sprintf("%s [DEBUG] session=%d %s", time.Now().UTC().Format("2006-01-02T15:04:05.000Z"), t.id, fmt.Sprintf(format, args...)))
}

func Result(err error) string {
	var dns *net.DNSError
	var verify *tls.CertificateVerificationError
	var unknown x509.UnknownAuthorityError
	var host x509.HostnameError
	var netErr net.Error
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded) || errors.As(err, &netErr) && netErr.Timeout():
		return "timeout"
	case errors.As(err, &dns):
		return "dns"
	case errors.As(err, &unknown):
		return "unknown_ca"
	case errors.As(err, &host):
		return "hostname_mismatch"
	case errors.As(err, &verify):
		return "certificate"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "refused"
	case errors.Is(err, syscall.ECONNRESET):
		return "reset"
	case errors.Is(err, io.EOF):
		return "eof"
	case errors.Is(err, io.ErrUnexpectedEOF):
		return "unexpected_eof"
	default:
		return fmt.Sprintf("failed(%T)", err)
	}
}

// Only known routes are printable. An IdP, redirect, dynamic path or unknown
// gateway service may include identifiers even in the path, before the query.
func Endpoint(path string) string {
	path = strings.TrimPrefix(path, "/passport/v1/")
	switch path {
	case "auth/psw", "auth/authCheck", "auth/accessCheck", "auth/sms", "auth/sendSms", "auth/smsCheckCode", "auth/customSms", "auth/token", "auth/totp", "auth/https", "auth/radius", "auth/challenge", "auth/bindAuthDevice", "auth/alert", "auth/testDevice", "auth/modifyPwd", "auth/qrcode", "auth/cert", "auth/secondaryCert", "auth/httpsOauth2", "auth/cas", "auth/oauth2", "auth/feishu", "auth/govDingtalk", "auth/dingtalk", "auth/qywechat", "auth/one_key",
		"public/authConfig", "public/spaConfig", "public/sendSms", "public/checkCode", "public/qrcode", "public/phoneNumber", "public/preCertAuth", "public/sessionIdExchange", "user/logout", "user/onlineInfo", "user/totpInfo", "user/qrcodeAuthStatus", "user/preEnhancedAuth", "security/queryDevice", "security/trustDevice", "security/untrustDevice",
		"/public/manifest", "/v1/service/init", "/controller/v1/public/antiMITMRequest", "/controller/v1/public/reportEnv", "/controller/v1/public/endpointStrategy", "/controller/v1/public/policyInfo", "/controller/v1/user/clientResource", "/controller/v1/user/notifyExchangeSPASeedOK",
		"/auth/token", "/por/login_radius.csp", "/por/logout.csp",
		"/por/changepwd.csp", "/por/conf.csp", "/por/hardid.csp", "/por/login_auth.csp", "/por/login_cert.csp", "/por/login_hid.csp", "/por/login_psw.csp", "/por/login_sms.csp", "/por/login_sms1.csp", "/por/login_token.csp", "/por/perinfo.csp", "/por/post_sms.csp", "/por/rand_code.csp", "/por/rclist.csp", "/por/submithid.csp", "/por/timequery.csp",
		"/vone/login/send_sms", "/vone/login/sms", "/vone/login/sms_r", "/vone/login/qrcode", "/vone/login/qrcode_auth_status", "/vone/login/qrcode_get_session_id",
		"/vone/login/get_sso_random", "/vone/login/query_sso_random_status", "/vone/login/oauth2", "/vone/login/get_config_info",
		"/vone/login/cert", "/vone/login/cert_r", "/vone/login/cert_auth_step3", "/vone/login/cert_auth_step3_r",
		"/vone/login/twofactor", "/vone/login/twofactor_r", "/vone/login/twofactor_auth_step3", "/vone/login/twofactor_auth_step3_r",
		"/vone/chg_pwd", "/vone/login/auth_param", "/vone/login/gid", "/vone/login/logout", "/vone/login/user_pswd", "/vone/login/user_pswd_r", "/vone/portal/res_list":
		return path
	case "":
		return "none"
	default:
		return "other"
	}
}

func Do(ctx context.Context, c *http.Client, req *http.Request) (*http.Response, error) {
	if !Enabled(ctx) {
		return c.Do(req)
	}
	start := time.Now()
	endpoint := Endpoint(req.URL.Path)
	method := req.Method
	if method != "POST" && method != "GET" {
		method = "other"
	}
	Printf(ctx, "http.begin method=%s endpoint=%s", method, endpoint)
	// Hooks may run concurrently or finish after Do returns. Store only
	// timing and transport metadata, never hostnames or certificate contents.
	var reused atomic.Bool
	var dns, tcp, handshake, firstByte, tlsVersion atomic.Int64
	elapsed := func() int64 { return time.Since(start).Milliseconds() }
	hooks := &httptrace.ClientTrace{
		DNSDone:     func(httptrace.DNSDoneInfo) { dns.Store(elapsed() + 1) },
		ConnectDone: func(_, _ string, _ error) { tcp.Store(elapsed() + 1) },
		TLSHandshakeDone: func(state tls.ConnectionState, _ error) {
			handshake.Store(elapsed() + 1)
			tlsVersion.Store(int64(state.Version))
		},
		GotConn:              func(info httptrace.GotConnInfo) { reused.Store(info.Reused) },
		GotFirstResponseByte: func() { firstByte.Store(elapsed() + 1) },
	}
	resp, err := c.Do(req.WithContext(httptrace.WithClientTrace(req.Context(), hooks)))
	status := 0
	if resp != nil {
		status = resp.StatusCode
	}
	if resp != nil && resp.TLS != nil {
		tlsVersion.Store(int64(resp.TLS.Version))
	}
	details := ""
	for _, item := range []struct {
		name string
		at   int64
	}{{"dns", dns.Load()}, {"tcp", tcp.Load()}, {"tls", handshake.Load()}, {"first_byte", firstByte.Load()}} {
		if item.at > 0 {
			details += fmt.Sprintf(" %s_at_ms=%d", item.name, item.at-1)
		}
	}
	if v := tlsVersion.Load(); v != 0 {
		details += fmt.Sprintf(" tls_version=0x%04x", v)
	}
	Printf(ctx, "http.end endpoint=%s status=%d elapsed_ms=%d reused=%t result=%s%s", endpoint, status, elapsed(), reused.Load(), Result(err), details)
	return resp, err
}
