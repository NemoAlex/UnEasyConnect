package client

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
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
