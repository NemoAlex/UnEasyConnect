package config

import (
	"bytes"
	"testing"
)

func TestProfileSourceRoundTrip(t *testing.T) {
	raw := []byte("vpn: {protocol: atrust, server: {env: SERVER}, atrust: {login_method: cas}}\nnetwork: {mode: {env: MODE}, socks_listen: {command: [unused]}}\n")
	p, refs, err := Decode(raw)
	if err != nil || len(refs) != 3 {
		t.Fatal(err)
	}
	if SupportsUnified(p.VPN.Protocol, p.LoginMethod()) {
		t.Fatal("CAS allowed unified gateway")
	}
	if err := SetSourceValue(&p, "network.mode", "socks"); err != nil {
		t.Fatal(err)
	}
	data, err := Encode(p, refs)
	if err != nil || !bytes.Contains(data, []byte("env: MODE")) {
		t.Fatal(err)
	}
	p, refs, err = Decode(data)
	if err != nil || p.Network.Mode != "" || len(refs) != 3 {
		t.Fatal("resolved data replaced source")
	}
}
func TestUnifiedModes(t *testing.T) {
	for _, protocol := range []string{"atrust", "easyconnect", "topsec", ""} {
		for _, method := range []string{"", "password", "cas", "cert", "sms", "qrcode", "portal"} {
			want := (protocol == "atrust" || protocol == "easyconnect") && (method == "" || method == "password")
			if SupportsUnified(protocol, method) != want {
				t.Error(protocol, method)
			}
		}
	}
}

func TestSourceEncodingOrder(t *testing.T) {
	var p Profile
	p.VPN.Protocol = "atrust"
	p.VPN.ATrust = &ATrustOptions{}
	refs := Sources{"vpn.atrust.device_id": {Env: "ID"}, "vpn.atrust.spa_code": {Env: "CODE"}, "vpn.atrust.captcha_type": {Env: "CAPTCHA"}}
	for range 30 {
		b, err := Encode(p, refs)
		if err != nil {
			t.Fatal(err)
		}
		a, d, s := bytes.Index(b, []byte("captcha_type:")), bytes.Index(b, []byte("device_id:")), bytes.Index(b, []byte("spa_code:"))
		if a < 0 || a >= d || d >= s {
			t.Fatal("missing or unordered optional source keys")
		}
	}
}
