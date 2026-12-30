package atrust

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestApplicationLinks(t *testing.T) {
	apps, _, err := parseApplications([]byte(`{"data":{"appList":{"data":{"appInfo":[{"apps":[
 {"accessModel":"WEB","name":"A","accessAddress":"https://example.test/path?private=t#secret"},
 {"accessModel":"WEB","accessAddress":"javascript:alert(1)"},
 {"accessModel":"L3VPN","extendModel":"VDI","accessAddress":"https://example.test/"},
 {"accessModel":"WEB","accessAddress":"https://user@elsewhere.test/"}]}]}}}}`))
	if err != nil || len(apps) != 4 || apps[0].Address != "https://example.test/path" || apps[2].Extension != "VDI" {
		t.Fatal(err, apps)
	}
	for _, a := range apps[1:] {
		if a.Address != "" {
			t.Fatal(a)
		}
	}
}

func TestApplicationResourceViews(t *testing.T) {
	apps, items, err := parseApplications([]byte(`{"data":{"appList":{"data":{"appInfo":[{"name":"办公","apps":[
		{"accessModel":"WEB","name":"主页","accessAddress":"https://portal.test:8443/private?ticket=private#private"},
		{"accessModel":"L3VPN","name":"研发","addressList":[
			{"host":"*.app.test","ip":["192.0.2.1","private"],"port":"8000-8999","protocol":"tcp"},
			{"host":"192.0.2.0/24","protocol":"icmp"}],
		 "excludeAddressList":[{"host":"192.0.2.4","protocol":"tcp","port":"8080"}]},
		{"accessModel":"WEB","accessAddress":"https://private@portal.test/"},
		{"accessModel":"OTHER","extendModel":"VDI","accessAddress":"https://private/"},
		{"accessModel":"L3VPN","addressList":[{"host":"https://private/","protocol":"tcp","port":"443"}]}
	]}]}}}}`))
	if err != nil || len(apps) != 5 || len(items) != 7 {
		t.Fatal(err, apps, items)
	}
	if items[0].BrowserURL != "https://portal.test:8443/private" || items[0].Port != "8443" || items[0].Address != "portal.test" ||
		items[1].Group != "办公" || items[1].Name != "研发" || items[1].Address != "*.app.test; 192.0.2.1" || items[1].Protocol != "TCP" || items[1].Port != "8000-8999" ||
		items[2].Protocol != "ICMP" || items[2].Port != "" || items[2].Reason != "" || items[3].Reason != "VPN 服务器策略已排除" || items[5].Service != "VDI" {
		t.Fatal(items)
	}
	for _, entry := range items[3:] {
		if entry.BrowserURL != "" || entry.Reason == "" {
			t.Fatal(entry)
		}
	}
	b, err := json.Marshal(items)
	if err != nil || strings.Contains(string(b), "private") {
		t.Fatal("exposed private metadata", err)
	}
	if _, entries, err := parseApplications([]byte(`{"data":{"appList":{"data":{"appInfo":[]}}}}`)); err != nil || entries == nil || len(entries) != 0 {
		t.Fatal("empty catalog", err)
	}
	if _, _, err := parseApplications([]byte(`{"data":{"appList":{"code":1,"data":{"appInfo":[]}}}}`)); err == nil {
		t.Fatal("failed query treated as empty")
	}
}
