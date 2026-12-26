package easyconnect

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func TestMidLoginCaptcha(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, code    string
		posts, images int
		want          string
	}{
		{"account", "20041", 2, 1, ""},
		{"ip", "20043", 2, 1, ""},
		{"refresh", "20053", 2, 2, ""},
		{"no captcha supplied", "20023", 2, 1, ""},
		{"turned on", "20004", 2, 1, ""},
		{"cancel", "20053", 1, 1, "canceled"},
		{"background", "20041", 1, 0, "手动连接"},
		{"device retry", "20043", 1, 0, "手动连接"},
		{"repeat", "20053", 2, 1, "手动连接"},
		{"locked", "20020", 1, 0, "锁定"},
		{"denied", "20004", 1, 0, "密码错误"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			images, posts := 0, 0
			c := &Client{server: "mock.invalid", nonInteractive: tc.name == "background"}
			c.http = &http.Client{Transport: smsTransport(func(r *http.Request) (*http.Response, error) {
				switch r.URL.Path {
				case "/por/login_auth.csp":
					return smsResponse(fmt.Sprintf("<Auth><TwfID>start</TwfID><RSA_ENCRYPT_KEY>%x</RSA_ENCRYPT_KEY><CSRF_RAND_CODE>first</CSRF_RAND_CODE></Auth>", key.N)), nil
				case "/por/rand_code.csp":
					images++
					if r.Header.Get("Cookie") != "TWFID=challenge" {
						t.Fatal("stale captcha session")
					}
					return smsResponse("image"), nil
				case "/por/login_psw.csp":
					posts++
					if r.ParseForm() != nil || posts > tc.posts {
						t.Fatal("unexpected password submission")
					}
					if posts == 1 {
						if r.PostForm.Get("svpn_rand_code") != "" {
							t.Fatal("unexpected captcha")
						}
						extra := ""
						if tc.name == "turned on" || tc.name == "locked" {
							extra = "<RndImg>1</RndImg>"
						}
						return smsResponse("<Auth><Result>0</Result><ErrorCode>" + tc.code + "</ErrorCode><TwfID>challenge</TwfID><CSRF_RAND_CODE>second</CSRF_RAND_CODE><Message>private</Message>" + extra + "</Auth>"), nil
					}
					if r.PostForm.Get("svpn_rand_code") != "abcd" || r.PostForm.Get("svpn_req_randcode") != "second" || r.Header.Get("Cookie") != "TWFID=challenge" {
						t.Fatal("wrong answer or stale login state")
					}
					if tc.name == "repeat" {
						return smsResponse("<Auth><ErrorCode>20053</ErrorCode></Auth>"), nil
					}
					return smsResponse("<Auth><Result>1</Result><TwfID>done</TwfID></Auth>"), nil
				default:
					t.Fatal("unexpected request")
					return nil, nil
				}
			})}
			c.challenge = func(_ context.Context, ch Challenge) (string, error) {
				if ch.Kind != "captcha" || string(ch.Image) != "image" || !strings.Contains(ch.Message, "原密码") || strings.Contains(ch.Message, "private") {
					t.Fatal("wrong captcha prompt")
				}
				if tc.name == "cancel" {
					return "", context.Canceled
				}
				if tc.name == "refresh" && images == 1 {
					return "", ErrRefreshCaptcha
				}
				return "abcd", nil
			}
			err := c.login(t.Context(), "demo", "example", tc.name == "device retry")
			if tc.want == "" {
				if err != nil || c.session != "done" {
					t.Fatal("login failed", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "private") || c.session != "" {
				t.Fatal("incorrect error or retained session", err)
			}
			if posts != tc.posts || images != tc.images {
				t.Fatal("unexpected submission count", posts, images)
			}
		})
	}
}

func TestLoginPolicyErrors(t *testing.T) {
	for code, want := range map[string]string{"20005": "时间段", "20007": "禁用", "20018": "授权上限", "20019": "并发", "20020": "锁定", "20040": "IP", "20042": "锁定", "20226": "并发", "20257": "已在线", "20266": "锁定"} {
		if err := loginPolicyError(code); err == nil || !strings.Contains(err.Error(), want) {
			t.Error(code, err)
		}
	}
	c := &Client{server: "mock.invalid", session: "start", challenge: func(context.Context, Challenge) (string, error) { return "123456", nil }}
	c.http = &http.Client{Transport: smsTransport(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/por/login_sms.csp":
			return smsResponse("<Auth><ErrorCode>1</ErrorCode><USER_PHONE>****1111</USER_PHONE></Auth>"), nil
		case "/por/login_sms1.csp":
			return smsResponse("<Auth><ErrorCode>20042</ErrorCode><NextAuth>7</NextAuth><Result>1</Result><Message>private</Message></Auth>"), nil
		}
		t.Fatal("unexpected authentication step")
		return nil, errors.New("unexpected")
	})}
	_, err := c.additionalAuth(t.Context(), map[string]string{"NextAuth": "2"}, false)
	if err == nil || !strings.Contains(err.Error(), "锁定") || strings.Contains(err.Error(), "private") {
		t.Fatal(err)
	}
}
