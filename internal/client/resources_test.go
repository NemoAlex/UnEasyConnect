package client

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"uneasyconnect/internal/resourceinfo"
)

func TestEasyConnectResourceCommand(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/por/login_auth.csp":
			fmt.Fprintf(w, "<Auth><TwfID>initial</TwfID><RSA_ENCRYPT_KEY>%x</RSA_ENCRYPT_KEY></Auth>", key.N)
		case "/por/login_psw.csp":
			fmt.Fprint(w, "<Auth><Result>1</Result><TwfID>private-session</TwfID></Auth>")
		case "/por/rclist.csp":
			if r.Method != "GET" || r.Header.Get("Cookie") != "TWFID=private-session" {
				t.Error("wrong catalog request")
			}
			fmt.Fprint(w, `<Resource><RcGroups><Group id="4" name="财务"/></RcGroups><Rcs>
			 <Rc type="1" name="采购" rc_grp_id="4" proto="0" host="app.test" port="443"/>
			 <Rc type="0" name="主页" host="https://user:private@www.test/private?ticket=private;private=abc"/>
			 <Rc type="2" name="其他" proto="3" host="10.1.2.3"/>
			 <Rc type="2" name="private" attr="1" host="10.2.3.4"/>
			 <Rc type="2" id="-98" name="private" host="10.2.3.4"/>
			 </Rcs></Resource>`)
		default:
			t.Error("unexpected request", r.URL.Path)
		}
	}))
	defer gateway.Close()
	path := writeConfig(t, fmt.Sprintf("vpn: {protocol: easyconnect, server: %s, username: test, password: test}\nconnection: {tls: {verify: false}}\nnetwork: {mode: tun}\n", gateway.URL))
	for q, n := range map[string]int{"": 3, "财务": 1, "Webvpn": 1, "APP.TEST": 1, "missing": 0} {
		var out strings.Builder
		err := Run(t.Context(), []string{"debug", "resources", "-config", path, "-search", q}, &out)
		var items []resourceinfo.Entry
		if err != nil || strings.Contains(out.String(), "private") || json.Unmarshal([]byte(out.String()), &items) != nil || len(items) != n || items == nil {
			t.Fatalf("%q output invalid: %v", q, err)
		}
		if q == "" && (items[0].Name != "采购" || items[0].Group != "财务" || items[0].Reason != "" || items[0].Port != "443" || items[1].Reason == "" || items[1].Address != "www.test" || items[2].Reason != "暂不支持该协议") {
			t.Fatal("missing resource attributes")
		}
	}
}

func TestTopsecResourceCommand(t *testing.T) {
	fixture, err := os.ReadFile("../topsec/testdata/auth_param.txt")
	if err != nil {
		t.Fatal(err)
	}
	policy := strings.NewReplacer(`auth_protocol:"1"`, `auth_protocol:"0"`, `data_protocol:"1"`, `data_protocol:"0"`).Replace(string(fixture))
	var queries, logouts atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/vone/login/auth_param":
			fmt.Fprint(w, policy)
		case "/":
			fmt.Fprint(w, "portal")
		case "/vone/login/user_pswd":
			fmt.Fprint(w, `{"Ret":0,"user_param":{"topafasfasfassession_id":"private-session"},"acl_list":[{"d_ip_v4":"192.0.2.9"}]}`)
		case "/vone/portal/res_list":
			for name, want := range map[string]string{"topafasfasfassession_id": "private-session", "pf_plugin_switch": "yes", "na_plugin_switch": "yes"} {
				if c, err := r.Cookie(name); r.Method != "GET" || err != nil || c.Value != want {
					t.Error("missing authenticated portal request", name)
				}
			}
			if queries.Add(1) == 4 {
				w.Header().Set("X-sv-ret", "-1")
				fmt.Fprint(w, `[{name:"private"}]`)
				return
			}
			fmt.Fprint(w, `[{module:"na",group_name:"财务",name:"报表",url:"https://app.test:8443/private?ticket=private"},
				{module:"na",show:"no",name:"private"},
				{module:"na",name:"服务",protocol:"tcp",ip:"198.51.100.7",port:"22"}]`)
		case "/vone/login/logout":
			logouts.Add(1)
			fmt.Fprint(w, `{"Ret":0}`)
		default:
			t.Error("unexpected request", r.URL.Path)
		}
	}))
	defer server.Close()
	path := writeConfig(t, fmt.Sprintf("vpn: {protocol: topsec, server: '%s', username: demo, password: example}\nconnection: {tls: {verify: false}}\nnetwork: {mode: tun}\n", server.URL))
	for i, query := range []string{"", "财务", "missing", "error"} {
		var out strings.Builder
		err := Run(t.Context(), []string{"debug", "resources", "-config", path, "-search", query}, &out)
		if queries.Load() != int32(i+1) || logouts.Load() != queries.Load() || strings.Contains(out.String(), "private") {
			t.Fatal("wrong query/logout count or exposed private data")
		}
		if query == "error" {
			if err == nil || out.Len() != 0 {
				t.Fatal("failed portal query returned a catalog")
			}
			continue
		}
		var got []resourceinfo.Entry
		if err != nil || json.Unmarshal([]byte(out.String()), &got) != nil || got == nil || len(got) != 2-i {
			t.Fatal(query, err, out.String())
		}
		if query == "财务" && (got[0].Name != "报表" || got[0].Address != "app.test" || got[0].Port != "8443") {
			t.Fatal(got)
		}
	}
}
