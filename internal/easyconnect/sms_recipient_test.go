package easyconnect

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"net/http"
	"strings"
	"testing"

	diag "uneasyconnect/internal/diagnostic"
)

func TestSMSRecipientLogin(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	const list = "<Auth><ErrorCode>1</ErrorCode><USER_PHONE>13800001111;13800002222</USER_PHONE><CURRENT_PHONE>0</CURRENT_PHONE></Auth>"
	for _, tc := range []struct {
		name, cfg, selection string
		bind, current, fail  bool
	}{
		{"new number", "<Auth><ErrorCode>1</ErrorCode><USER_PHONE/></Auth>", "13800002222", true, false, false},
		{"not bound", "<Auth><ErrorCode>20016</ErrorCode></Auth>", "13800002222", true, false, false},
		{"select another", list, "2", false, false, false},
		{"current", list, "1", false, true, false},
		{"rejected send", list, "2", false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &Client{server: "mock.invalid"}
			var log strings.Builder
			ctx := diag.Start(diag.WithSink(t.Context(), func(line string) { log.WriteString(line) }), "easyconnect")
			sends, verifies, prompts := 0, 0, 0
			c.http = &http.Client{Transport: smsTransport(func(r *http.Request) (*http.Response, error) {
				switch r.URL.Path {
				case "/por/login_auth.csp":
					return smsResponse(fmt.Sprintf("<Auth><TwfID>start</TwfID><AllowBindSms>1</AllowBindSms><RSA_ENCRYPT_KEY>%x</RSA_ENCRYPT_KEY></Auth>", key.N)), nil
				case "/por/login_psw.csp":
					return smsResponse("<Auth><ErrorCode>2</ErrorCode><NextAuth>2</NextAuth></Auth>"), nil
				case "/por/login_sms.csp":
					return smsResponse(tc.cfg), nil
				case "/por/post_sms.csp", "/por/get_sms.csp":
					sends++
					if tc.current || prompts != 2 || (r.URL.Path == "/por/get_sms.csp") != tc.bind || r.Method != "POST" || r.ParseForm() != nil || len(r.PostForm) != 2 {
						t.Fatal("unexpected delivery")
					}
					phone, index := "", "1"
					if tc.bind {
						phone, index = tc.selection, "0"
					}
					if r.PostForm.Get("phone_number") != phone || r.PostForm.Get("phone_index") != index {
						t.Fatal("wrong recipient")
					}
					if tc.fail {
						return smsResponse("<Auth><ErrorCode>20011</ErrorCode></Auth>"), nil
					}
					return smsResponse("<Auth><ErrorCode>1</ErrorCode><TwfID>sent</TwfID></Auth>"), nil
				case "/por/login_sms1.csp", "/por/login_sms2.csp":
					verifies++
					if tc.fail || !tc.current && r.Header.Get("Cookie") != "TWFID=sent" || (r.URL.Path == "/por/login_sms2.csp") != tc.bind || r.ParseForm() != nil || len(r.PostForm) != 1 || r.PostForm.Get("svpn_inputsms") != "123987" {
						t.Fatal("wrong verification")
					}
					return smsResponse("<Auth><ErrorCode>1</ErrorCode><Result>1</Result><TwfID>done</TwfID></Auth>"), nil
				default:
					t.Fatalf("unexpected %s", r.URL.Path)
					return nil, nil
				}
			})}
			c.challenge = func(_ context.Context, ch Challenge) (string, error) {
				prompts++
				if prompts == 1 {
					if tc.bind {
						if ch.Kind != "bind-phone" {
							t.Fatal("missing binding prompt")
						}
					} else if ch.Kind != "sms-phone" || ch.Required != 1 || strings.Join(ch.Choices, ",") != "****1111（当前）,****2222" {
						t.Fatal("missing masked choices")
					}
					return tc.selection, nil
				}
				want := "****2222"
				if tc.current {
					want = "****1111"
				}
				if ch.Kind != "sms" || ch.Recipient != want || ch.SMSStatus.RequiresSend == tc.current || ch.ResendSMS == nil {
					t.Fatal("incorrect challenge")
				}
				if !tc.current {
					st, err := ch.ResendSMS()
					if err != nil || st.RequiresSend != tc.fail {
						t.Fatal("wrong status", err)
					}
					_, _ = ch.ResendSMS() // cooldown
				}
				return "123987", nil
			}
			err := c.Login(ctx, "demo", "test")
			if (err != nil) != tc.fail || prompts != 2 || (sends == 1) == tc.current || !tc.fail && (c.session != "done" || verifies != 1) || strings.Contains(log.String(), "1380000") || strings.Contains(log.String(), "123987") {
				t.Fatal("unexpected login outcome", err)
			}
		})
	}
}

func TestSMSDestinationInvalid(t *testing.T) {
	for _, v := range []string{"0", "3", "+1234abc", "1234567890123456"} {
		c := &Client{allowBindSMS: true, challenge: func(context.Context, Challenge) (string, error) { return v, nil }}
		for _, phone := range []string{"", "****1111;****2222"} {
			if _, _, _, err := c.smsDestination(t.Context(), map[string]string{"USER_PHONE": phone, "ErrorCode": "1"}); err == nil {
				t.Fatal("invalid phone or selection accepted")
			}
		}
	}
}
