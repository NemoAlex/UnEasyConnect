package easyconnect

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestConnectedCatalogExclusions(t *testing.T) {
	p, err := tunnelPolicy(t.Context(), []byte(`<Resource><Rcs>
 <Rc id="one" name="可用" type="1" proto="0" host="192.0.2.2" port="443"/>
 <Rc id="two" name="受限" type="1" proto="0" host="https://192.0.2.3" port="443"/>
 </Rcs><SD><Global enable="1"/><rclist rclist="two"/></SD></Resource>`))
	if err != nil {
		t.Fatal(err)
	}
	if len(p.entries) != 2 || p.entries[0].Reason != "" || p.entries[1].Reason != "VPN 服务器策略已排除" {
		t.Fatal("missing resource status")
	}
	if p.entries[1].BrowserURL != "" || p.AllowsTCPResource("192.0.2.3", 443) {
		t.Fatal("listed resource must remain excluded")
	}
}

func TestCatalogBrowserLinks(t *testing.T) {
	p, err := tunnelPolicy(t.Context(), []byte(`<Resource><Rcs>
	<Rc type="1" proto="0" host="https://office.example/private/home?page=1&amp;lang=zh#/inbox" port="443"/>
	<Rc type="1" proto="0" svc="http" host="192.0.2.3:/private/home" port="8080~8080"/>
	<Rc type="1" proto="0" svc="https" host="files.example:9443/private/home;" port="9443;"/>
	<Rc type="2" proto="0" host="http://portal.example:80/private/home" port="80~90"/>
	<Rc type="1" proto="0" host="https://office.example;https://files.example" port="443;443"/>
	<Rc type="1" proto="0" host="https://user:private@office.example" port="443"/>
	<Rc type="1" proto="0" host="https://office.example/?%74icket=private" port="443"/>
	<Rc type="1" proto="0" host="https://office.example/#/login?access_token=private" port="443"/>
	<Rc type="1" proto="0" host="https://*.example" port="443"/>
	<Rc type="1" proto="0" host="ftp://files.example" port="21"/>
	<Rc type="1" proto="0" host="192.0.2.9" port="80"/>
	<Rc type="1" proto="0" svc="http" host="app.example" port="8080~8090"/>
	<Rc type="2" proto="0" svc="http" host="192.0.2.0/24" port="80"/>
	<Rc type="1" proto="1" host="https://office.example" port="443"/>
	<Rc type="0" host="https://webvpn.example"/>
	</Rcs></Resource>`))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"https://office.example/private/home?page=1&lang=zh#/inbox",
		"http://192.0.2.3:8080/private/home",
		"https://files.example:9443/private/home",
		"http://portal.example:80/private/home",
	}
	if len(p.entries) != 15 {
		t.Fatalf("got %d resources", len(p.entries))
	}
	for i, entry := range p.entries {
		if i < len(want) {
			if entry.BrowserURL != want[i] {
				t.Errorf("entry %d: got %q, want %q", i, entry.BrowserURL, want[i])
			}
		} else if entry.BrowserURL != "" {
			t.Errorf("unexpected browser link for entry %d", i)
		}
	}
	if b, err := json.Marshal(p.entries); err != nil || strings.Contains(string(b), "private") {
		t.Fatal("catalog export leaked link details")
	}
}
