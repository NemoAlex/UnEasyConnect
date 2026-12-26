package atrustspa

import (
	"fmt"
	"strings"
	"testing"
)

func TestSPAGatewayCode(t *testing.T) {
	const code = "AbC1-xyZ2-XpQr"
	for _, tc := range []struct{ target, raw string }{
		{"vpn.example:443", "  " + code + "\n"},
		{"vpn.example:443", `{"loginAddress":"https://VPN.example/","spaSecret":"` + code + `"}`},
		{"vpn.example:8443", `{"spaSecret":"` + code + `","loginAddress":"https://vpn.example:8443"}`},
		{"[2001:db8::1]:443", `{"loginAddress":"https://[2001:db8::1]:443","spaSecret":"` + code + `"}`},
	} {
		got, err := CodeForGateway(tc.target, tc.raw)
		if err != nil || got != code {
			t.Errorf("code changed or rejected for %s: %v", tc.target, err)
		}
	}
}

func TestSPARejectMismatchedOrAmbiguousCredential(t *testing.T) {
	const code = "AbC1-xyZ2-XpQr"
	inputs := []string{
		`{"model":1,"data":"opaque"}`,
		`{"spaSecret":"` + code + `"}`,
		`{"loginAddress":"https://vpn.example","spaSecret":null}`,
		`{"loginAddress":"https://vpn.example","spaSecret":"` + code + `","spaSecret":"` + code + `"}`,
		`{"loginAddress":"https://other.example","loginAddress":"https://vpn.example","spaSecret":"` + code + `"}`,
		`{"loginAddress":"https://vpn.example","spaSecret":"` + code + `"} {}`,
		`{"loginAddress":"https://vpn.example","spaSecret":"` + code + `"`,
		`{"loginAddress":"https://vpn.example","spaSecret":"` + code + `","proxy":"other.example"}`,
		"AbC1-xyZ2-XpQr!", "AbC1 xyZ2 XpQr", "AbC1-xyZ2-中文",
	}
	for _, address := range []string{"http://vpn.example", "https://vpn.example:8443", "https://other.example", "https://vpn.example:", "https://user@vpn.example", "https://vpn.example/path", "https://vpn.example?", "https://vpn.example#x"} {
		inputs = append(inputs, fmt.Sprintf(`{"loginAddress":%q,"spaSecret":%q}`, address, code))
	}
	for i, raw := range inputs {
		if d, err := New("vpn.example:443", raw, "", nil); d != nil || err == nil || strings.Contains(err.Error(), code) || strings.Contains(err.Error(), "example") {
			t.Errorf("input %d accepted or exposed", i)
		}
	}
}
