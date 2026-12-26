package resourceinfo

import "testing"

func TestWebURL(t *testing.T) {
	for _, raw := range []string{"javascript:alert(1)", "//test", "https://user:p@host/", "https://*.test", "https://host:65536", "https://a/;https://b/", "https://a https://b", "https://a,b", "https://a\\b", "https://a/\n"} {
		if WebURL(raw) != nil {
			t.Errorf("accepted ambiguous or unsafe URL %q", raw)
		}
	}
	for _, raw := range []string{"https://app.test:8443/index", "http://192.0.2.1/", "https://test/path%20one"} {
		if got := WebURL(raw + "?ticket=test#secret"); got == nil || got.String() != raw {
			t.Errorf("incorrect launch target for %q", raw)
		}
	}
}
