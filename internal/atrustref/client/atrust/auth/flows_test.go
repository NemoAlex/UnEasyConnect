package auth

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"uneasyconnect/internal/atrustref/client/authchallenge"
)

func TestPasswordChangeFormOnce(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for _, code := range []int{0, 123, alreadyLoggedIn} {
		var calls atomic.Int32
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			if r.Method != "POST" || r.URL.Path != "/passport/v1/auth/modifyPwd" || r.ParseForm() != nil {
				t.Error("wrong request")
			}
			for field, want := range map[string]string{"oldPassword": "old_123", "newPassword": "new_123"} {
				enc, _ := hex.DecodeString(r.PostForm.Get(field))
				plain, err := rsa.DecryptPKCS1v15(rand.Reader, key, enc)
				if err != nil || string(plain) != want {
					t.Error("password form mismatch")
				}
			}
			fmt.Fprintf(w, `{"code":%d,"data":{"nextService":"auth/modifyPwd"}}`, code)
		}))
		s := newTLSTestSession(srv)
		s.pubKey = key.N.Text(16)
		s.pubKeyExp = strconv.Itoa(key.E)
		saved := ""
		s.passwordChange = &PasswordChange{Old: "old", Prompt: func(PasswordPolicy) (string, string, error) { return "", "new", nil }, Saved: func(_, v string) { saved = v }}
		err = s.continueAuth(authStep{Service: "auth/modifyPwd", Nonce: "123"})
		srv.Close()
		if err == nil || calls.Load() != 1 || (saved == "new") != (code == 0) {
			t.Fatal(code, calls.Load(), err)
		}
	}
}

func TestDeviceAndAlert(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var body map[string]string
		if r.Method != "POST" || json.NewDecoder(r.Body).Decode(&body) != nil {
			t.Error("missing payload")
		}
		switch body["action"] {
		case "getQRCode":
			fmt.Fprint(w, `{"code":0,"data":{"data":"data:image/png;base64,eA==","nextService":"auth/testDevice"}}`)
		case "verify":
			if body["code"] != "001234" {
				t.Error("missing code")
			}
			fmt.Fprint(w, `{"code":0,"data":{"nextService":"auth/alert","message":"notice","taskId":"a"}}`)
		default:
			if !strings.HasSuffix(r.URL.Path, "/auth/alert") || r.URL.Query().Get("taskId") != "a" {
				t.Error("invalid alert")
			}
			fmt.Fprint(w, `{"code":0}`)
		}
	}))
	defer srv.Close()
	s := newTLSTestSession(srv)
	s.challengeHandler = authchallenge.HandlerFuncs{Code: func(ch authchallenge.CodeChallenge) (authchallenge.CodeResponse, error) {
		if ch.Kind == "test-device" && string(ch.Image) == "x" {
			return authchallenge.CodeResponse{Code: "001234"}, nil
		}
		if ch.Kind != "alert" || ch.Message != "notice" {
			t.Fatal(ch)
		}
		return authchallenge.CodeResponse{Code: "确认"}, nil
	}}
	if err := s.continueAuth(authStep{Service: "auth/testDevice"}); err != nil {
		t.Fatal(err)
	}
	s.nonInteractive = true
	for _, service := range []string{"auth/alert", "auth/testDevice", "auth/modifyPwd"} {
		if s.continueAuth(authStep{Service: service, Alert: "notice"}) == nil {
			t.Fatal(service)
		}
	}
	if calls.Load() != 3 {
		t.Fatal(calls.Load())
	}
}

func TestQRConfirmation(t *testing.T) {
	for _, state := range []string{"confirmed", "timeout"} {
		var sent atomic.Bool
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/passport/v1/public/qrcode":
				fmt.Fprint(w, "picture")
			case "/passport/v1/user/qrcodeAuthStatus":
				fmt.Fprintf(w, `{"code":0,"data":{"uuid":"id","status":%q}}`, state)
			case "/passport/v1/auth/qrcode":
				sent.Store(true)
				fmt.Fprint(w, `{"code":0,"data":{"nextService":"auth/sms"}}`)
			default:
				t.Error(r.URL.Path)
			}
		}))
		s := newTLSTestSession(srv)
		s.challengeHandler = authchallenge.HandlerFuncs{Code: func(ch authchallenge.CodeChallenge) (authchallenge.CodeResponse, error) {
			if ch.Kind != "qrcode" || string(ch.Image) != "picture" {
				t.Fatal(ch)
			}
			return authchallenge.CodeResponse{Code: "确认"}, nil
		}}
		err := (QRLogin{}).login(s, AuthInfo{})
		srv.Close()
		if (err == nil) != (state == "confirmed") || sent.Load() != (state == "confirmed") || err == nil && s.nextStep.Service != "auth/sms" {
			t.Fatal(state, err)
		}
	}
}

func TestCertificateTicket(t *testing.T) {
	for _, secondary := range []bool{true, false} {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/preCertAuth") {
				if len(r.TLS.PeerCertificates) == 0 || r.URL.Query().Get("service") != "https://"+r.Host {
					t.Error("missing mTLS")
				}
				http.Redirect(w, r, "https://"+r.Host+"/portal/transition.html?ticket=t", 302)
				return
			}
			var body map[string]string
			if len(r.TLS.PeerCertificates) != 0 || json.NewDecoder(r.Body).Decode(&body) != nil || body["ticket"] != "t" || body["skipSecondaryAuth"] != "0" || (body["domain"] == "office") == secondary || strings.HasSuffix(r.URL.Path, "secondaryCert") != secondary {
				t.Error("bad certificate exchange")
			}
			fmt.Fprint(w, `{"code":0}`)
		}))
		srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
		srv.StartTLS()
		s := newTLSTestSession(srv)
		s.ConfigureTLS(srv.Client().Transport.(*http.Transport).TLSClientConfig, nil)
		s.certificate = &srv.TLS.Certificates[0]
		_, err := s.authenticateCertificate("office", secondary)
		srv.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestHandoffBoundToGateway(t *testing.T) {
	for _, match := range []bool{false, true} {
		var exchanged atomic.Bool
		gateway := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/authConfig") {
				fmt.Fprint(w, `{"code":0,"data":{"isLogin":1}}`)
				return
			}
			var body map[string]string
			if !strings.HasSuffix(r.URL.Path, "/sessionIdExchange") || json.NewDecoder(r.Body).Decode(&body) != nil || body["sidTicket"] != "once" {
				t.Error("exchange")
			}
			exchanged.Store(true)
			fmt.Fprint(w, `{"code":0}`)
		}))
		addr := gateway.URL
		if !match {
			addr = "https://different.example"
		}
		local := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			if r.URL.Host != "localhost.sangfor.com.cn:54631" || r.URL.Path != "/v1/service/init" || r.Method != "POST" {
				t.Error("destination")
			}
			fmt.Fprintf(rec, `{"code":0,"data":{"addr":%q,"sidTicket":"once"}}`, addr)
			return rec.Result(), nil
		})}
		s := newTLSTestSession(gateway)
		s.verifyCode = "verify"
		s.pubKey = "public"
		err := s.handoff(local)
		gateway.Close()
		if exchanged.Load() != match || (err == nil) != match {
			t.Fatal(err)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestProviderConfig(t *testing.T) {
	for kind, conf := range map[string]string{"dingtalk": "dingTalk", "govDingtalk": "govDingTalk", "feishu": "feishu", "qywechat": "qyWechat"} {
		var i AuthInfo
		if err := json.Unmarshal([]byte(fmt.Sprintf(`{"authType":"auth/%s","%sQrcodeConf":{"appid":"demo","agentid":"a","client_id":"cid","state":"now","require_url":"https://provider.example/login","redirect_uri":"https://gw.example/passport/v1/auth/%s"}}`, kind, conf, kind)), &i); err != nil {
			t.Fatal(err)
		}
		i.prepareProvider("gw.example", providerConfigs{})
		u, err := url.Parse(i.LoginURL)
		if err != nil || u.Hostname() != "provider.example" || u.Query().Get("state") != "now" {
			t.Fatal(kind)
		}
		i.LoginURL = ""
		data, _ := json.Marshal(i)
		if strings.Contains(string(data), "now") {
			t.Fatal("state in probe")
		}
	}
}
