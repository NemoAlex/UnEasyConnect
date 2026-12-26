package topsec

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestPortalResources(t *testing.T) {
	r, e := ParsePortalResources([]byte(`[{name:"test",ip:"192.0.2.1",port:"443",module:"na",desc:"a:b"}]`))
	if e != nil || len(r) != 1 || r[0].IP != "192.0.2.1" {
		t.Fatal(e)
	}
	for _, b := range []string{`null`, `{}`, `[alert(1)]`, `[{name:"x"}];run()`, `[{port:443}]`} {
		if _, e := ParsePortalResources([]byte(b)); e == nil {
			t.Fatal("accepted invalid response")
		}
	}
	c := &Client{}
	if _, e := c.FetchPortalResources(context.Background()); e == nil {
		t.Fatal("unauthenticated read")
	}
}
func TestPrivateResourceCapture(t *testing.T) {
	p := os.Getenv("TOPSEC_RESOURCE_CAPTURE")
	if p == "" {
		t.Skip("optional local capture")
	}
	b, e := os.ReadFile(p)
	if e != nil {
		t.Fatal(e)
	}
	r, e := ParsePortalResources(b)
	if e != nil {
		t.Fatal(e)
	}
	t.Logf("parsed %d portal resources; values withheld", len(r))
}

func TestTopsecLoginCatalog(t *testing.T) {
	c := &Client{session: "session", loginInfo: []byte(`{"acl_list":[{"d_ip_v4":"192.0.2.99"}],"res_list":[
		{"module":"na","group_name":"defaultGroup","name":"服务","ip":"192.0.2.5","mask":"255.255.255.0","subnet":"192.0.2.0/24","domain":"server.test","protocol":"tcp","port":"22"},
		{"module":"na","name":"主页","url":"http://site.test:8080/private?ticket=private#private"},
		{"module":"na","name":"登录","sso_switch":"yes","url":"https://sso.test/private","websso":{"data_string":"private"}},
		{"module":"wv","domain":"webvpn.test","url_wv":"https://gateway.test/private"},
		{"module":"na","url_show":"no","url":"https://private.test","ip":"192.0.2.33"},
		{"module":"na","url":"https://user:private@internal.test/"},
		{"module":"na","url":"javascript:alert(1)"},
		{"module":"cifs","url":"/vone/portal/private"},
		{"module":"va","name":"private"},
		{"module":"na","show":"no","name":"private"}
	]}`)}
	items, err := c.ResourceCatalog(t.Context())
	if err != nil || len(items) != 8 {
		t.Fatal(err, items)
	}
	if e := items[0]; e.Group != "默认组" || e.Type != "NA" || e.Address != "server.test; 192.0.2.0/24" || e.Protocol != "TCP" || e.Port != "22" || e.BrowserURL != "" {
		t.Fatal(e)
	}
	if items[1].BrowserURL != "http://site.test:8080/private" || items[2].Reason == "" || items[3].Reason == "" || items[4].Address != "" {
		t.Fatal(items)
	}
	for _, item := range items[2:] {
		if item.BrowserURL != "" {
			t.Fatal("incorrect direct link", item)
		}
	}
	b, err := json.Marshal(items)
	if err != nil || strings.Contains(string(b), "private") || strings.Contains(string(b), "192.0.2.99") {
		t.Fatal("unexpected disclosure", err)
	}
	c.loginInfo = []byte(`{"res_list":[]}`)
	if entries, err := c.ResourceCatalog(t.Context()); err != nil || entries == nil || len(entries) != 0 {
		t.Fatal("empty snapshot", err)
	}
	c.session = ""
	if _, err := c.ResourceCatalog(t.Context()); err == nil {
		t.Fatal("unauthenticated catalog")
	}
}

func TestTopsecPortalEnvelope(t *testing.T) {
	if r, err := ParsePortalResources([]byte(`{Ret:"0",res_list:[{name:"site",module:"na"}]}`)); err != nil || len(r) != 1 {
		t.Fatal(err, r)
	}
	for _, raw := range []string{`{Ret:-1,res_list:[]}`, `{res_list:null}`, `{res_list:[]};alert(1)`, strings.Repeat(" ", 1<<20) + "[]"} {
		if _, err := ParsePortalResources([]byte(raw)); err == nil {
			t.Fatal("invalid response accepted")
		}
	}
}
