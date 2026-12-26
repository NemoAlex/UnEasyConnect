package easyconnect

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestGatewayMethods(t *testing.T) {
	key := strings.Repeat("f", 256)
	for _, tc := range []struct {
		start, deny, key, prefer string
		password, cert           bool
	}{
		{"", "", key, "", true, false},
		{"1", "1", key, "password", false, false},
		{"0", "1", "", "cert", false, true},
		{"0", "", key, "cert", false, true},
		{"0", "0", key, "cert", true, true},
		{"5", "", key, "usb_key", false, false},
	} {
		f := map[string]string{"TwfID": "private", "StartAuth": tc.start, "Deny_normal_user": tc.deny, "RSA_ENCRYPT_KEY": tc.key, "enablethirdpartycert": "1", "enablewechatqrcode": "1", "Oauth2_enable": `[{"plugin_alias":"dingding"},{"plugin_alias":"private"}]`}
		p, err := gatewayMethods(f)
		if err != nil || p.PasswordAuth != tc.password || p.Preferred != tc.prefer || p.CertificateAuth != tc.cert || len(p.OtherMethods) != 2 {
			t.Fatal(tc.start, p, err)
		}
		b, _ := json.Marshal(p)
		if strings.Contains(string(b), "private") {
			t.Fatal("probe disclosed data")
		}
	}
}

func TestDisabledPasswordStopsBeforeChallenge(t *testing.T) {
	c := &Client{server: "test.invalid", challenge: func(context.Context, Challenge) (string, error) { t.Fatal("unexpected prompt"); return "", nil }}
	c.http = &http.Client{Transport: smsTransport(func(r *http.Request) (*http.Response, error) {
		if r.Method != "GET" {
			t.Fatal("submitted password")
		}
		return smsResponse("<Auth><TwfID>initial</TwfID><StartAuth>0</StartAuth><RndImg>1</RndImg><Deny_normal_user>1</Deny_normal_user></Auth>"), nil
	})}
	if err := c.Login(t.Context(), "user", "password"); err == nil || !strings.Contains(err.Error(), "禁用") || c.session != "" {
		t.Fatal(err)
	}
}
