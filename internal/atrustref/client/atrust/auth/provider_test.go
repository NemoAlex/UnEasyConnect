package auth

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"uneasyconnect/internal/atrustref/client/authchallenge"
	"uneasyconnect/internal/browserlogin"
	"uneasyconnect/internal/diagnostic"
)

func TestScanConfigurations(t *testing.T) {
	const host = "gw.example:8443"
	for _, tc := range []struct {
		label, kind, field, options, mode, problem string
	}{
		{"new", "dingtalk", "dingTalk", `"supportNewAPI":true,"appKey":"key","corpId":"corp"`, "ding_new", ""},
		{"new_over_old", "dingtalk", "dingTalk", `"supportNewAPI":1,"appKey":"key","corpId":"corp","appid":"old","require_url":"https://id.example/"`, "ding_new", ""},
		{"legacy", "dingtalk", "dingTalk", `"supportNewAPI":false,"appid":"app","require_url":"https://oapi.dingtalk.com/connect/oauth2/sns_authorize"`, "ding_legacy", ""},
		{"no_corp", "dingtalk", "dingTalk", `"appKey":"key","supportNewAPI":"1"`, "manual", "missing_corpid"},
		{"feishu", "feishu", "feishu", `"appid":"app","require_url":"https://passport.feishu.cn/suite/passport/oauth/authorize"`, "feishu", ""},
		{"no_app", "feishu", "feishu", `"require_url":"https://id.example/"`, "manual", "missing_appid"},
		{"gov", "govDingtalk", "govDingTalk", `"client_id":"app","require_url":"https://login-pro.ding.zj.gov.cn/oauth2/auth.htm","embedMode":1`, "gov", ""},
		{"gov_bool", "govDingtalk", "govDingTalk", `"client_id":"app","require_url":"https://login.dg-work.cn/oauth2/auth.htm","embedMode":true`, "gov", ""},
		{"custom", "govDingtalk", "govDingTalk", `"client_id":"app","require_url":"https://example.org/oauth2/auth.htm","embedMode":"true"`, "manual", ""},
	} {
		t.Run(tc.label, func(t *testing.T) {
			redirect := "https://" + host + "/passport/v1/auth/" + tc.kind + "?sfDomain=office&extra=x%2By"
			field := tc.field + "QrcodeConf"
			raw := fmt.Sprintf(`{"state":"s+&","redirect_uri":%q,%s}`, url.QueryEscape(redirect), tc.options)
			var defaults providerConfigs
			if err := json.Unmarshal([]byte(`{"`+field+`":`+raw+`}`), &defaults); err != nil {
				t.Fatal(err)
			}
			for _, source := range []string{"instance", "global"} {
				conf := raw
				if source == "global" {
					conf = "null"
				}
				var info AuthInfo
				if err := json.Unmarshal([]byte(fmt.Sprintf(`{"authType":"auth/%s","loginUrl":"http://bad.example/","loginDomain":"office","%s":%s}`, tc.kind, field, conf)), &info); err != nil {
					t.Fatal(err)
				}
				info.prepareProvider(host, defaults)
				if info.providerSource != source || info.providerProblem != tc.problem || info.scan.Mode != tc.mode || (info.ExternalLoginError() != nil) != (tc.problem != "") {
					t.Fatalf("source=%s problem=%s mode=%s", info.providerSource, info.providerProblem, info.scan.Mode)
				}
				if tc.problem != "" {
					continue
				}
				u, err := url.Parse(info.LoginURL)
				if err != nil {
					t.Fatal(err)
				}
				q := u.Query()
				if q.Get("state") != "s+&" || q.Get("redirect_uri") != redirect {
					t.Fatal("state or redirect double encoded")
				}
				if tc.mode == "ding_new" && (u.Host != "login.dingtalk.com" || q.Get("client_id") != "key" || q.Get("corpId") != "corp" || q.Get("scope") != "openid corpid" || q.Get("prompt") != "consent" || q.Has("appid")) {
					t.Fatal("wrong DingTalk API")
				}
				info.LoginURL = ""
				b, _ := json.Marshal(info)
				if strings.Contains(string(b), "redirect_uri") || strings.Contains(string(b), "QrcodeConf") {
					t.Fatal("probe leaked configuration")
				}
			}
		})
	}
	if qrTimeout(json.RawMessage(`"12"`)) != 12*time.Second || qrTimeout(json.RawMessage("30")) != 30*time.Second || qrTimeout(json.RawMessage("-1")) != 0 {
		t.Fatal("invalid QR lifetime")
	}
}

func TestRelativeCASEntry(t *testing.T) {
	const path = "/passport/v1/public/casLogin"
	for _, entry := range []string{path, path + "?domain=abc%2B123", "//other.example" + path, path + "#fragment", path + "/../other", path + "%2Fextra", "/passport/v1/public/oauth2Getcode"} {
		info := AuthInfo{AuthType: "auth/cas", LoginURL: entry}
		info.prepareProvider("gateway.example:8443", providerConfigs{})
		if entry == path || strings.HasPrefix(entry, path+"?") {
			if info.ExternalLoginError() != nil || info.LoginURL != "https://gateway.example:8443"+entry {
				t.Fatal("CAS entry not preserved")
			}
		} else if info.ExternalLoginError() == nil {
			t.Fatal("unexpected relative CAS entry", entry)
		}
	}
}

func TestRelativeOAuthEntry(t *testing.T) {
	for _, path := range []string{"/passport/v1/public/oauth2Getcode?state=one", "/passport/v2/public/oauth2Getcode?state=one", "//other.example/", "/other", "/passport/v1/public/oauth2Getcode/../bad", "/passport/v1/public/oauth2Getcode#fragment", "/passport/v1/public/oauth2Getcode%2Fother"} {
		info := AuthInfo{AuthType: "auth/oauth2", LoginURL: path}
		info.prepareProvider("gw.example:8443", providerConfigs{})
		if strings.HasSuffix(path, "?state=one") {
			if info.ExternalLoginError() != nil || info.LoginURL != "https://gw.example:8443"+path {
				t.Fatal("relative OAuth entry lost")
			}
		} else if info.ExternalLoginError() == nil {
			t.Fatal("accepted unknown relative entry")
		}
	}
}

func TestPortalStepFields(t *testing.T) {
	location := "https://gw.example/portal/shortcut.html?data=" + url.QueryEscape(`{"ticket":"ticket"}`) + "&nextService=auth%2FauthCheck"
	step, err := parsePortalStep(location, "gw.example", false)
	if err != nil || step.Service != "auth/authCheck" || step.Ticket != "ticket" {
		t.Fatal("missed top-level next service")
	}
	for _, extra := range []string{"&nextService=other", "&error=denied", "&type=common_error"} {
		if _, err := parsePortalStep(location+extra, "gw.example", false); err == nil {
			t.Fatal("conflicting callback")
		}
	}
}

func TestDingTalkDirectCallback(t *testing.T) {
	const path = "/passport/v1/auth/dingtalk"
	var submissions atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case path:
			q := r.URL.Query()
			if q.Get("authCode") != "sample" || q.Get("supportNewAPI") != "1" || q.Get("state") != "s" {
				t.Error("wrong DingTalk callback")
			}
			w.Header().Set("Location", "/portal/qrcode_middle.html?nextService=auth%2Ftoken&subtype=https&authId=a&taskId=t")
			w.WriteHeader(http.StatusFound)
		case "/passport/v1/public/authConfig":
			fmt.Fprint(w, `{"code":0}`)
		case "/passport/v1/auth/token":
			var body map[string]string
			if json.NewDecoder(r.Body).Decode(&body) != nil || body["authId"] != "a" || body["taskId"] != "t" || body["code"] != "example" {
				t.Error("incorrect secondary authentication")
			}
			submissions.Add(1)
			fmt.Fprint(w, `{"code":0}`)
		default:
			t.Error("unexpected gateway request", r.URL.Path)
		}
	}))
	defer srv.Close()
	s := newTLSTestSession(srv)
	defer s.Close()
	info := AuthInfo{AuthType: "auth/dingtalk", LoginURL: browserlogin.DingTalkURL + "?client_id=app&scope=openid&response_type=code&state=s&redirect_uri=" + url.QueryEscape(srv.URL+path)}
	info.prepareProvider(s.baseHost, providerConfigs{})
	s.challengeHandler = authchallenge.HandlerFuncs{
		ExternalLogin: func(ch authchallenge.ExternalLoginChallenge) (authchallenge.ExternalLoginResponse, error) {
			return authchallenge.ExternalLoginResponse{CallbackURL: srv.URL + path + "?authCode=sample&state=s"}, nil
		},
		Code: func(ch authchallenge.CodeChallenge) (authchallenge.CodeResponse, error) {
			if ch.Kind != authchallenge.CodeCustomToken {
				t.Fatalf("unexpected challenge %s", ch.Kind)
			}
			return authchallenge.CodeResponse{Code: "example"}, nil
		},
	}
	if err := (ProviderLogin{Kind: info.AuthType}).login(s, info); err != nil {
		t.Fatal(err)
	}
	if err := s.continueAuth(s.nextStep); err != nil || submissions.Load() != 1 {
		t.Fatal("missing token submission", err)
	}
}

func TestDingTalkCallbackFields(t *testing.T) {
	const path = "/passport/v1/auth/dingtalk"
	const state = "&state=private-state"
	const flag = "&supportNewAPI=1"
	for _, tc := range []struct {
		name, query, diagnostic string
		valid                   bool
	}{
		{"same", "authCode=private-A&code=private-A" + state, "code_count=1 auth_code_count=1 codes_equal=true", true},
		{"different", "code=private-B&extra=private%20value&authCode=private-A" + state, "code_count=1 auth_code_count=1 codes_equal=false", true},
		{"code only", "code=private-B" + state, "auth_code_count=0", true},
		{"existing flag", "authCode=private-A" + flag + state, "api_flag_count=1", true},
		{"duplicate code", "authCode=private-A&code=a&code=b" + state, "code_count=2", false},
		{"duplicate authCode", "authCode=a&authCode=b&code=c" + state, "auth_code_count=2", false},
		{"blank authCode", "code=private-A&authCode=%20" + state, "auth_code_blank=true", false},
		{"missing codes", "other=private-A" + state, "code_count=0 auth_code_count=0", false},
		{"duplicate state", "authCode=private-A" + state + state, "state_count=2", false},
		{"wrong state", "authCode=private-A&state=private-other", "result=state_mismatch", false},
		{"wrong domain", "authCode=private-A&sfDomain=private-domain" + state, "result=domain_mismatch", false},
		{"temporary", "authCode=private-A&loginTmpCode=private-tmp" + state, "temporary=true", false},
		{"bad flag", "authCode=private-A&supportNewAPI=0" + state, "result=invalid_api_flag", false},
		{"duplicate flag", "authCode=private-A" + flag + flag + state, "api_flag_count=2", false},
		{"malformed", "authCode=private-A&extra=%zz" + state, "malformed=true", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case path:
					calls.Add(1)
					want := tc.query
					if !strings.Contains(want, flag) {
						want += flag
					}
					if r.URL.RawQuery != want {
						t.Error("callback query was changed")
					}
					w.Header().Set("Location", "/portal/qrcode_middle.html?nextService=auth%2Ftoken&subtype=https&authId=a&taskId=t")
					w.WriteHeader(http.StatusFound)
				case "/passport/v1/public/authConfig":
					fmt.Fprint(w, `{"code":0}`)
				default:
					t.Error("unexpected request")
				}
			}))
			defer srv.Close()
			var log strings.Builder
			ctx := diagnostic.Start(diagnostic.WithSink(t.Context(), func(line string) { log.WriteString(line) }), "atrust")
			s := NewSessionContext(ctx, strings.TrimPrefix(srv.URL, "https://"), nil)
			defer s.Close()
			info := AuthInfo{AuthType: "auth/dingtalk", LoginURL: browserlogin.DingTalkURL + "?client_id=app&scope=openid&response_type=code" + state + "&redirect_uri=" + url.QueryEscape(srv.URL+path)}
			info.prepareProvider(s.baseHost, providerConfigs{})
			s.challengeHandler = authchallenge.HandlerFuncs{ExternalLogin: func(authchallenge.ExternalLoginChallenge) (authchallenge.ExternalLoginResponse, error) {
				return authchallenge.ExternalLoginResponse{CallbackURL: srv.URL + path + "?" + tc.query}, nil
			}}
			err := (ProviderLogin{Kind: info.AuthType}).login(s, info)
			if (err == nil) != tc.valid || (tc.valid && calls.Load() != 1) || (!tc.valid && calls.Load() != 0) {
				t.Fatalf("calls=%d err=%v", calls.Load(), err)
			}
			if strings.Contains(log.String(), "private") || strings.Contains(log.String(), srv.URL) {
				t.Fatal("sensitive callback data logged")
			}
			if !strings.Contains(log.String(), "atrust.dingtalk callback_fields") || !strings.Contains(log.String(), tc.diagnostic) {
				t.Fatal(log.String())
			}
		})
	}
}

func TestPortalStepSecondary(t *testing.T) {
	for _, page := range []string{"shortcut", "qrcode_middle"} {
		t.Run(page, func(t *testing.T) {
			const ticket = `{"ticket":"example"}`
			parse := func(data, fields string) (authStep, error) {
				location := "https://gw.example/portal/" + page + ".html?data=" + url.QueryEscape(data) + "&nextService=auth%2Ftoken&" + fields
				return parsePortalStep(location, "gw.example", page == "qrcode_middle")
			}
			for _, key := range []string{"subtype", "subType"} {
				for _, kind := range []string{"totp", "https"} {
					step, err := parse(ticket, key+"="+kind+"&authId=a&taskId=t&actionType=prevEffect")
					if err != nil || step.Service != "auth/"+kind || step.AuthID != "a" || step.TaskID != "t" || step.ActionType != "prevEffect" {
						t.Errorf("%s=%s gave service %q, IDs %q/%q, action %q, err %v", key, kind, step.Service, step.AuthID, step.TaskID, step.ActionType, err)
					}
				}
			}
			options := url.QueryEscape(`[{"authType":"auth/token","subType":"totp","authId":"a"},{"authType":"auth/sms","authId":"b"}]`)
			step, err := parse(`{"params":{"taskId":"t"}}`, "authId=a&nextServiceList="+options)
			if err != nil || step.Service != "auth/totp" || step.TaskID != "t" || len(step.Options) != 2 {
				t.Fatal("lost secondary authentication options", err)
			}
			step, err = parse(`{"subtype":"totp"}`, "subtype=totp&subType=totp")
			if err != nil || step.Service != "auth/totp" {
				t.Fatal("identical subtype fields rejected", err)
			}
			for _, conflict := range []struct{ data, fields string }{
				{ticket, "subtype=totp&subType=https"},
				{ticket, "subtype=totp&subtype=totp"},
				{`{"subType":"https"}`, "subtype=totp"},
				{`{"authId":"a"}`, "authId=b"},
				{`{"params":{"taskId":"t"}}`, "taskId=other"},
				{ticket, "nextServiceList=invalid"},
				{ticket, "nextServiceList=" + options + "&nextServiceList=" + options},
				{`{"nextServiceList":[{"authId":"other"}]}`, "nextServiceList=" + options},
			} {
				if _, err := parse(conflict.data, conflict.fields); err == nil {
					t.Errorf("accepted conflicting fields %s", conflict.fields)
				}
			}
		})
	}
}

func TestPolicyNoticeMatchesAction(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/controller/v1/public/policyInfo" {
			t.Error(r.URL.Path)
		}
		fmt.Fprint(w, `{"code":0,"data":{"effect":{"args":{"noticeContent":"current"}},"prevEffect":{"args":{"noticeContent":"before"}}}}`)
	}))
	defer srv.Close()
	s := newTLSTestSession(srv)
	defer s.Close()
	for phase, want := range map[string]string{"effect": "current", "prevEffect": "before", "": "before", "invalid": ""} {
		got, err := s.policyNotice("p", phase)
		if got != want || (err != nil) != (phase == "invalid") {
			t.Fatal("displayed wrong policy", phase)
		}
	}
}
