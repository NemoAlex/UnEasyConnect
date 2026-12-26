package easyconnect

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAdditionalAuth(t *testing.T) {
	for _, kind := range []string{"sms", "totp"} {
		t.Run(kind, func(t *testing.T) {
			calls := 0
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Cookie") != "TWFID=initial" {
					t.Error("missing session")
				}
				switch r.URL.Path {
				case "/por/login_sms.csp":
					w.Write([]byte("<USER_PHONE>13812345678</USER_PHONE>"))
				case "/por/login_sms1.csp", "/por/login_token.csp":
					calls++
					r.ParseForm()
					key := "svpn_inputsms"
					success := "Auth sms suc"
					if kind == "totp" {
						key = "svpn_inputtoken"
						success = "Totp auth succ"
					}
					if r.Form.Get(key) != "123456" {
						t.Error("incorrect code")
					}
					w.Write([]byte("<Auth><Message>" + success + "</Message><TwfID>authenticated</TwfID></Auth>"))
				default:
					t.Error("unexpected endpoint")
				}
			}))
			defer s.Close()
			c, e := New(Options{Server: s.URL, Dialer: &net.Dialer{}, Timeout: time.Second, Insecure: true, ChallengeHandler: func(_ context.Context, ch Challenge) (string, error) {
				if ch.Kind != kind || (kind == "sms" && ch.Recipient != "****5678") {
					t.Error("wrong challenge")
				}
				return "123456", nil
			}})
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			c.session = "initial"
			next := "2"
			if kind == "totp" {
				next = "7"
			}
			if _, e = c.additionalAuth(context.Background(), map[string]string{"NextAuth": next}, false); e != nil {
				t.Fatal(e)
			}
			if calls != 1 || c.session != "authenticated" {
				t.Fatal("authentication not completed")
			}
		})
	}
}
func TestUnknownAuthentication(t *testing.T) {
	c := &Client{}
	_, e := c.additionalAuth(context.Background(), map[string]string{"NextAuth": "99"}, false)
	if e == nil || !strings.Contains(e.Error(), "尚未支持") {
		t.Fatal(e)
	}
}

func TestLoginStopsForDeviceAuthentication(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, fields, want string
		afterToken         bool
	}{
		{"registration", "<NextService>hid/hard_signature</NextService>", "登记", false},
		{"submitted", "<ErrorCode>20200</ErrorCode>", "等待管理员审批", false},
		{"submit failed", "<ErrorCode>20201</ErrorCode>", "提交失败", false},
		{"pending", "<ErrorCode>20202</ErrorCode>", "等待审批", false},
		{"existing", "<ErrorCode>20203</ErrorCode>", "已有该设备", false},
		{"timeout", "<ErrorCode>20204</ErrorCode>", "超时", false},
		{"limit", "<ErrorCode>20205</ErrorCode>", "上限", false},
		{"busy", "<ErrorCode>20206</ErrorCode>", "繁忙", false},
		{"group limit", "<ErrorCode>20207</ErrorCode>", "上限", false},
		{"sys limit", "<ErrorCode>20208</ErrorCode>", "上限", false},
		{"auto registered", "<ErrorCode>20209</ErrorCode>", "重新登录", false},
		{"bad params", "<ErrorCode>20210</ErrorCode>", "参数无效", false},
		{"blocked", "<ErrorCode>20056</ErrorCode>", "硬件特征码", false},
		{"missing", "<ErrorCode>20233</ErrorCode>", "硬件特征码", false},
		{"incorrect", "<ErrorCode>20013</ErrorCode>", "验证失败", false},
		{"failure before next step", "<ErrorCode>20046</ErrorCode><NextAuth>4</NextAuth>", "验证失败", true},
		{"token then registration", "<NextService>hid/hard_signature</NextService>", "登记", true},
		{"token then admin", "<NextService>hid/contact_admin</NextService>", "联系管理员", true},
		{"token then rejected", "<NextService>hid/code_failed</NextService>", "验证失败", true},
		{"token then pending", "<ErrorCode>20202</ErrorCode>", "等待审批", true},
		{"unknown device step", "<NextService>hid/private-value</NextService>", "设备认证", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gateway := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/por/login_auth.csp":
					fmt.Fprintf(w, "<Auth><TwfID>initial</TwfID><RSA_ENCRYPT_KEY>%x</RSA_ENCRYPT_KEY></Auth>", key.N)
					return
				case "/por/login_psw.csp":
					if tc.afterToken {
						fmt.Fprint(w, "<Auth><NextAuth>7</NextAuth></Auth>")
						return
					}
				case "/por/login_token.csp":
					if !tc.afterToken {
						t.Error("unexpected token request")
					}
				default:
					t.Error("unexpected request", r.URL.Path)
					http.NotFound(w, r)
					return
				}
				// A successful individual step must not override a pending device check.
				fmt.Fprintf(w, "<Auth><Result>1</Result><Message>Totp auth succ private-value</Message><TwfID>private-session</TwfID>%s</Auth>", tc.fields)
			}))
			defer gateway.Close()
			c, err := New(Options{Server: gateway.URL, Dialer: &net.Dialer{}, Timeout: time.Second, Insecure: true,
				ChallengeHandler: func(context.Context, Challenge) (string, error) { return "123456", nil }})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			err = c.Login(context.Background(), "user", "password")
			if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "private-") {
				t.Fatalf("expected a redacted device status containing %q, got %v", tc.want, err)
			}
			if c.session != "" || c.passwordSession != "" {
				t.Fatal("retained session after incomplete device authentication")
			}
		})
	}
}

func TestCertificateAuthentication(t *testing.T) {
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/por/login_cert.csp" || len(r.TLS.PeerCertificates) == 0 {
			t.Error("missing certificate exchange")
		}
		w.Write([]byte("<Auth><Result>1</Result><TwfID>authenticated</TwfID></Auth>"))
	}))
	s.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	s.StartTLS()
	defer s.Close()
	cert := s.TLS.Certificates[0]
	c, e := New(Options{Server: s.URL, Dialer: &net.Dialer{}, Timeout: time.Second, Insecure: true, Certificate: &cert})
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	c.session = "initial"
	if _, e = c.additionalAuth(context.Background(), map[string]string{"NextAuth": "0"}, false); e != nil {
		t.Fatal(e)
	}
	if c.session != "authenticated" {
		t.Fatal("session not updated")
	}
}

func TestCaptchaLogin(t *testing.T) {
	images, submissions := 0, 0
	key, e := rsa.GenerateKey(rand.Reader, 1024)
	if e != nil {
		t.Fatal(e)
	}
	seen := false
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/por/login_auth.csp":
			fmt.Fprintf(w, "<Auth><TwfID>initial</TwfID><RSA_ENCRYPT_KEY>%x</RSA_ENCRYPT_KEY><RndImg>1</RndImg></Auth>", key.N)
		case "/por/rand_code.csp":
			if r.Header.Get("Cookie") != "TWFID=initial" {
				t.Error("missing captcha session")
			}
			images++
			fmt.Fprintf(w, "image-%d", images)
		case "/por/login_psw.csp":
			r.ParseForm()
			submissions++
			if r.Form.Get("svpn_rand_code") != "ABCD" {
				t.Error("missing captcha answer")
			}
			seen = true
			w.Write([]byte("<Auth><Result>1</Result><NextAuth>-1</NextAuth><TwfID>authenticated</TwfID></Auth>"))
		default:
			t.Error("unexpected path")
		}
	}))
	defer s.Close()
	c, e := New(Options{Server: s.URL, Dialer: &net.Dialer{}, Timeout: time.Second, Insecure: true, ChallengeHandler: func(_ context.Context, ch Challenge) (string, error) {
		if string(ch.Image) == "image-1" {
			return "", ErrRefreshCaptcha
		}
		if ch.Kind != "captcha" || string(ch.Image) != "image-2" {
			t.Error("wrong challenge")
		}
		return "ABCD", nil
	}})
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	if e = c.Login(context.Background(), "user", "password"); e != nil {
		t.Fatal(e)
	}
	if !seen || images != 2 || submissions != 1 {
		t.Fatal("unexpected password or captcha count")
	}
}

func TestNonInteractiveDoesNotSendSMS(t *testing.T) {
	c, err := New(Options{Server: "https://127.0.0.1:1", Dialer: &net.Dialer{}, Timeout: time.Second, NonInteractive: true})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, err = c.additionalAuth(context.Background(), map[string]string{"NextAuth": "2"}, false)
	if err == nil || !strings.Contains(err.Error(), "SMS authentication required") {
		t.Fatalf("should stop before contacting SMS endpoint: %v", err)
	}
}

func TestAdditionalAuthFailures(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/por/login_sms.csp" {
			fmt.Fprint(w, "<USER_PHONE>13812345678</USER_PHONE>")
			return
		}
		fmt.Fprint(w, "<Auth><Result>0</Result><Message>secret-value</Message></Auth>")
	}))
	defer server.Close()
	for next, want := range map[string]string{"2": "短信", "7": "动态口令", "0": "客户端证书"} {
		c, err := New(Options{Server: server.URL, Dialer: &net.Dialer{}, Insecure: true, Certificate: &tls.Certificate{}, Timeout: time.Second, ChallengeHandler: func(context.Context, Challenge) (string, error) { return "123456", nil }})
		if err != nil {
			t.Fatal(err)
		}
		c.session = "initial"
		_, err = c.additionalAuth(t.Context(), map[string]string{"NextAuth": next}, false)
		c.Close()
		if err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "secret-value") {
			t.Fatal(next, err)
		}
	}
}

func TestExternalTOTP(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/por/login_token.csp" || r.FormValue("svpn_inputtoken") != "012345" {
			t.Error("wrong token request")
		}
		fmt.Fprint(w, "<Auth><Message>Totp auth succ</Message><TwfID>authenticated</TwfID></Auth>")
	}))
	defer srv.Close()
	reads := 0
	c, err := New(Options{Server: srv.URL, Dialer: &net.Dialer{}, Timeout: time.Second, Insecure: true, NonInteractive: true, TOTPProvider: func(ctx context.Context) (string, error) {
		reads++
		return "012345", ctx.Err()
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if reads != 0 {
		t.Fatal("early read")
	}
	c.session = "initial"
	if _, err = c.additionalAuth(t.Context(), map[string]string{"NextAuth": "7"}, false); err != nil || reads != 1 || c.session != "authenticated" {
		t.Fatal("external TOTP", err)
	}
}

func TestAuthStepResult(t *testing.T) {
	for _, tt := range []struct {
		code, result, next string
		legacy, want       bool
	}{
		{"1", "1", "", false, true},
		{"20021", "", "-1", false, true},
		{"1", "2", "7", false, true},
		{"2", "", "2", false, true},
		{"2", "1", "-1", true, false},
		{"1", "2", "", true, false},
		{"20032", "1", "7", true, false},
		{"0", "1", "", true, false},
		{"1", "0", "", true, false},
		{"", "", "", false, false},
		{"", "", "", true, true},
	} {
		fields := map[string]string{"ErrorCode": tt.code, "Result": tt.result, "NextAuth": tt.next}
		if got := authStepSucceeded(fields, tt.legacy); got != tt.want {
			t.Errorf("%v legacy=%t got %t", fields, tt.legacy, got)
		}
	}
}

func TestSMSAndTokenStructuredReplies(t *testing.T) {
	for _, code := range []string{"1", "20032"} {
		c := &Client{session: "start", server: "test.invalid", challenge: func(context.Context, Challenge) (string, error) { return "123456", nil }}
		c.http = &http.Client{Transport: smsTransport(func(r *http.Request) (*http.Response, error) {
			switch r.URL.Path {
			case "/por/login_sms.csp":
				return smsResponse("<Auth><USER_PHONE>****1234</USER_PHONE></Auth>"), nil
			case "/por/login_sms1.csp":
				return smsResponse("<Auth><ErrorCode>2</ErrorCode><Result>2</Result><NextService>auth/token</NextService><TwfID>token</TwfID></Auth>"), nil
			case "/por/login_token.csp":
				if r.Header.Get("Cookie") != "TWFID=token" {
					t.Fatal("stale session")
				}
				message := ""
				if code != "1" {
					message = "Totp auth succ"
				}
				return smsResponse("<Auth><ErrorCode>" + code + "</ErrorCode><Result>1</Result><Message>" + message + "</Message></Auth>"), nil
			}
			t.Fatal("unexpected endpoint")
			return nil, nil
		})}
		_, err := c.additionalAuth(t.Context(), map[string]string{"NextAuth": "2"}, false)
		if (err == nil) != (code == "1") {
			t.Fatalf("code=%s err=%v", code, err)
		}
	}
}
