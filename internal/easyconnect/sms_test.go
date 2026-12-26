package easyconnect

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	diag "uneasyconnect/internal/diagnostic"
)

type smsTransport func(*http.Request) (*http.Response, error)

func (f smsTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func smsResponse(body string) *http.Response {
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}
}

func TestSMSResendEligibility(t *testing.T) {
	for _, tc := range []struct {
		name, body, suffix string
	}{
		{"legacy text", "请输入验证码：", ""},
		{"legacy XML", "<USER_PHONE>****1234</USER_PHONE>", "****1234"},
		{"no result code", "<Auth><USER_PHONE>****1234</USER_PHONE></Auth>", "****1234"},
		{"unbound", "<Auth><ErrorCode>1</ErrorCode><USER_PHONE></USER_PHONE></Auth>", ""},
		{"no bound number", "<Auth><ErrorCode>1</ErrorCode><USER_PHONE/></Auth>", ""},
		{"invalid list", "<Auth><ErrorCode>1</ErrorCode><USER_PHONE>****1234;;****5678</USER_PHONE></Auth>", ""},
		{"duplicate fields", "<Auth><ErrorCode>1</ErrorCode><USER_PHONE>****1234</USER_PHONE><USER_PHONE>****5678</USER_PHONE></Auth>", ""},
		{"two replies", "<Auth><ErrorCode>1</ErrorCode><USER_PHONE>****1234</USER_PHONE></Auth><Auth><USER_PHONE>****5678</USER_PHONE></Auth>", ""},
		{"other index", "<Auth><ErrorCode>1</ErrorCode><USER_PHONE>****1234</USER_PHONE><CURRENT_PHONE>1</CURRENT_PHONE></Auth>", "****1234"},
		{"malformed phone", "<Auth><ErrorCode>1</ErrorCode><USER_PHONE>private-value</USER_PHONE></Auth>", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &Client{server: "mock.invalid", session: "test"}
			c.http = &http.Client{Transport: smsTransport(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path != "/por/login_sms.csp" {
					t.Fatal("unexpected SMS action")
				}
				return smsResponse(tc.body), nil
			})}
			c.challenge = func(_ context.Context, ch Challenge) (string, error) {
				if ch.ResendSMS != nil || ch.Recipient != tc.suffix {
					t.Fatal("expected masked, input-only challenge")
				}
				return "", context.Canceled
			}
			if _, err := c.authenticateSMS(t.Context(), nil, &smsResends{}); !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
		})
	}
}

func TestSMSPreviousStep(t *testing.T) {
	for _, code := range []string{"1", "2", "20021", "20014"} {
		t.Run(code, func(t *testing.T) {
			allowed := code != "20014"
			c := &Client{server: "mock.invalid", session: "test"}
			c.http = &http.Client{Transport: smsTransport(func(r *http.Request) (*http.Response, error) {
				if !allowed || r.URL.Path != "/por/login_sms.csp" {
					t.Fatal("unexpected SMS action")
				}
				return smsResponse("<Auth><ErrorCode>1</ErrorCode><USER_PHONE>****1234</USER_PHONE></Auth>"), nil
			})}
			c.challenge = func(_ context.Context, ch Challenge) (string, error) {
				if !allowed || ch.ResendSMS == nil || ch.SMSStatus.RetryAt.IsZero() {
					t.Fatal("incorrect challenge or previous-step cooldown")
				}
				return "", context.Canceled
			}
			_, err := c.additionalAuth(t.Context(), map[string]string{"NextService": "auth/sms", "ErrorCode": code, "SmsSendInterval": "40"}, false)
			if err == nil || errors.Is(err, context.Canceled) != allowed {
				t.Fatal("unexpected SMS result", err)
			}
		})
	}
}

func TestSMSResendLimits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		t0 := time.Now()
		var log strings.Builder
		ctx := diag.Start(diag.WithSink(t.Context(), func(line string) { log.WriteString(line) }), "easyconnect")
		sent := 0
		c := &Client{server: "private-host.invalid", session: "private-session"}
		c.http = &http.Client{Transport: smsTransport(func(r *http.Request) (*http.Response, error) {
			switch r.URL.Path {
			case "/por/login_sms.csp":
				return smsResponse("<Auth><ErrorCode>1</ErrorCode><USER_PHONE>****1234</USER_PHONE><SmsSendInterval>27</SmsSendInterval><IS_IN_PERIOD>1</IS_IN_PERIOD></Auth>"), nil
			case "/por/post_sms.csp":
				sent++
				switch sent {
				case 1:
					return nil, context.DeadlineExceeded
				case 2:
					return smsResponse("<Auth><ErrorCode>1</ErrorCode><SmsIsStillValid>17</SmsIsStillValid></Auth>"), nil
				case 3:
					return smsResponse("<Auth><ErrorCode>1</ErrorCode></Auth>"), nil
				}
			}
			t.Fatal("unexpected request")
			return nil, nil
		})}
		var stale func() (SMSResendStatus, error)
		c.challenge = func(_ context.Context, ch Challenge) (string, error) {
			if ch.ResendSMS == nil || !ch.SMSStatus.RetryAt.Equal(t0.Add(27*time.Second)) || !strings.Contains(ch.SMSStatus.Message, "有效") {
				t.Fatal("initial SMS state", ch.SMSStatus)
			}
			stale = ch.ResendSMS
			check := func(want int) SMSResendStatus {
				t.Helper()
				status, err := ch.ResendSMS()
				if err != nil || sent != want {
					t.Fatalf("sent=%d want=%d err=%v", sent, want, err)
				}
				return status
			}
			check(0)
			time.Sleep(27 * time.Second)
			if s := check(1); time.Until(s.RetryAt) != time.Minute || !strings.Contains(s.Message, "无法确认") {
				t.Fatal(s)
			}
			time.Sleep(59 * time.Second)
			check(1)
			time.Sleep(time.Second)
			if s := check(2); time.Until(s.RetryAt) != 17*time.Second {
				t.Fatal(s)
			}
			time.Sleep(17 * time.Second)
			if s := check(3); !s.Disabled || !strings.Contains(s.Message, "上限") {
				t.Fatal(s)
			}
			time.Sleep(time.Hour)
			check(3)
			return "", context.Canceled
		}
		if _, err := c.authenticateSMS(ctx, nil, &smsResends{}); !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		if _, err := stale(); !errors.Is(err, context.Canceled) {
			t.Fatal("retained callback is live", err)
		}
		if !strings.Contains(log.String(), "endpoint=/por/post_sms.csp") || strings.Contains(log.String(), "private") || strings.Contains(log.String(), "phone_number") {
			t.Fatal("unexpected SMS diagnostics")
		}
	})
}

func TestSMSResendInFlight(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started := make(chan struct{})
		done := make(chan error, 1)
		c := &Client{server: "mock.invalid", session: "test"}
		c.http = &http.Client{Transport: smsTransport(func(r *http.Request) (*http.Response, error) {
			close(started) // a second request would panic
			<-r.Context().Done()
			return nil, r.Context().Err()
		})}
		var stale func() (SMSResendStatus, error)
		c.challenge = func(_ context.Context, ch Challenge) (string, error) {
			stale = ch.ResendSMS
			go func() { _, err := ch.ResendSMS(); done <- err }()
			<-started
			if _, err := ch.ResendSMS(); err != nil {
				t.Fatal(err)
			}
			return "", context.Canceled
		}
		if _, err := c.answerSMS(t.Context(), Challenge{Kind: "sms"}, &smsResends{}); !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		c.Close()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatal("pending request not canceled", err)
		}
		if _, err := stale(); !errors.Is(err, context.Canceled) {
			t.Fatal("stale callback", err)
		}
	})
}

func TestSMSResendUntrustedReplies(t *testing.T) {
	for _, tc := range []struct {
		body, text         string
		disabled, terminal bool
	}{
		{"<html>private-value</html>", "无法确认", false, false},
		{"<Auth><Result>1</Result><Message>private-value</Message></Auth>", "无法确认", false, false},
		{"<Auth><ErrorCode>1</ErrorCode><TwfID>other</TwfID></Auth><Auth/>", "无法确认", false, false},
		{"<Auth><ErrorCode>20017</ErrorCode></Auth>", "不支持", true, false},
		{"<Auth><ErrorCode>20014</ErrorCode></Auth>", "", false, true},
		{"<Auth><ErrorCode>1</ErrorCode><TwfID>private-value!</TwfID></Auth>", "", false, true},
	} {
		c := &Client{server: "mock.invalid", session: "test"}
		c.http = &http.Client{Transport: smsTransport(func(r *http.Request) (*http.Response, error) {
			return smsResponse(tc.body), nil
		})}
		status, _, err := c.sendSMS(t.Context(), smsRecipient{})
		if (err != nil) != tc.terminal || status.Disabled != tc.disabled || !strings.Contains(status.Message, tc.text) ||
			strings.Contains(status.Message, "private") || c.session != "test" {
			t.Errorf("unexpected status %+v err=%v", status, err)
		}
	}
}
