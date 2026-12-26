package easyconnect

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

func TestRadiusChallenge(t *testing.T) {
	for _, fields := range []map[string]string{{"ErrorCode": "20029"}, {"NextAuth": "6"}, {"NextService": "auth/challenge"}} {
		fields["ChallengeMsg"] = "Enter\x1b\nPIN"
		c := &Client{session: "start", server: "test.invalid"}
		var prompts []string
		c.challenge = func(ctx context.Context, ch Challenge) (string, error) {
			prompts = append(prompts, ch.Kind+" "+ch.Message)
			return "one+two", nil
		}
		c.http = &http.Client{Transport: smsTransport(func(r *http.Request) (*http.Response, error) {
			switch r.URL.Path {
			case "/por/login_radius.csp":
				if r.Method != "POST" || r.PostFormValue("svpn_inputradius") != "one+two" || len(r.PostForm) != 1 {
					t.Fatal("wrong response form")
				}
				return smsResponse("<Auth><ErrorCode>2</ErrorCode><NextAuth>7</NextAuth><TwfID>rotated</TwfID></Auth>"), nil
			case "/por/login_token.csp":
				if r.Header.Get("Cookie") != "TWFID=rotated" {
					t.Fatal("session")
				}
				return smsResponse("<Auth><Result>1</Result></Auth>"), nil
			default:
				t.Fatal(r.URL.Path)
				return nil, nil
			}
		})}
		if !hasNextAuth(fields) {
			t.Fatal("missing challenge")
		}
		if _, err := c.additionalAuth(t.Context(), fields, false); err != nil || strings.Join(prompts, ",") != "radius Enter PIN,totp " {
			t.Fatal(prompts, err)
		}
	}
}

func TestRadiusNoReplay(t *testing.T) {
	for _, code := range []string{"20030", "20047"} {
		count := 0
		c := &Client{server: "test.invalid", session: "initial", challenge: func(context.Context, Challenge) (string, error) { count++; return "private", nil }}
		c.http = &http.Client{Transport: smsTransport(func(*http.Request) (*http.Response, error) {
			return smsResponse("<Auth><ErrorCode>" + code + "</ErrorCode><Result>1</Result><NextAuth>6</NextAuth><ChallengeMsg>private</ChallengeMsg></Auth>"), nil
		})}
		for _, verify := range []bool{true, false} {
			_, err := c.additionalAuth(t.Context(), map[string]string{"NextAuth": "6"}, verify)
			if err == nil || strings.Contains(err.Error(), "private") {
				t.Fatal(err)
			}
		}
		if count != 1 {
			t.Fatal(count)
		}
	}
}
