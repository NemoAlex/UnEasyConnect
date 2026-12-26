package main

import (
	"testing"
	"uneasyconnect/internal/client"
)

func TestEasyConnectCertDraft(t *testing.T) {
	c := &controller{}
	v := &c.file.VPN
	v.Protocol = "easyconnect"
	v.EasyConnect = &client.EasyConnectOptions{}
	v.Username = "user"
	c.file.Sources = client.Sources{"vpn.password": {File: "source"}}
	off := false
	c.file.Connection.TLS.Verify = &off
	c.switchEasyConnectMethod("cert")
	if v.Username != "" || len(c.file.Sources) != 0 || !c.verificationRequired() || c.file.Connection.TLS.Verify != nil {
		t.Fatal("credentials retained or gateway verification disabled")
	}
	c.switchEasyConnectMethod("password")
	if v.Username != "user" || c.file.Sources["vpn.password"].File != "source" || c.verificationRequired() {
		t.Fatal("lost password draft")
	}
}
