package easyconnect

import "testing"

func TestConnectedCatalogExclusions(t *testing.T) {
	p, err := tunnelPolicy(t.Context(), []byte(`<Resource><Rcs>
 <Rc id="one" name="可用" type="1" proto="0" host="192.0.2.2" port="443"/>
 <Rc id="two" name="受限" type="1" proto="0" host="192.0.2.3" port="443"/>
 </Rcs><SD><Global enable="1"/><rclist rclist="two"/></SD></Resource>`))
	if err != nil {
		t.Fatal(err)
	}
	if len(p.entries) != 2 || p.entries[0].Reason != "" || p.entries[1].Reason != "网关策略已排除" {
		t.Fatal("missing resource status")
	}
	if p.AllowsTCPResource("192.0.2.3", 443) {
		t.Fatal("listed resource must remain excluded")
	}
}
