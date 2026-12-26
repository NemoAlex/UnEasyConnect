package atrust

import (
	"context"
	"testing"

	"uneasyconnect/internal/atrustref/client/atrust/auth"
	"uneasyconnect/internal/easyconnect"
)

func TestBrowserDomainChoices(t *testing.T) {
	a := auth.AuthInfo{AuthType: "auth/feishu", AuthID: "first", LoginDomain: "office", AuthName: "公司", LoginURL: "https://login.example/?state=one"}
	b := a
	b.AuthID = "second"
	other := a
	other.LoginDomain = "lab"
	for _, many := range []bool{false, true} {
		infos := []auth.AuthInfo{a, b}
		if many {
			infos = append(infos, other)
		}
		c := Client{method: "feishu", AllowRememberDomain: true}
		c.opts.ChallengeHandler = func(_ context.Context, ch easyconnect.Challenge) (string, error) {
			if (ch.RememberDomain != nil) != many {
				t.Fatal("incorrect domain preference")
			}
			return "2", nil
		}
		got, err := c.chooseDomain(t.Context(), infos)
		if err != nil || got.authID != "second" {
			t.Fatal(err, got)
		}
		c.collectDomains(infos)
		if many {
			if len(c.domains) != 2 || c.domains[0].Label != "公司 (office)" || c.domains[1].Label != "公司 (lab)" {
				t.Fatal(c.domains)
			}
		} else if len(c.domains) != 1 {
			t.Fatal("same domain entries created a switch menu")
		}
	}
}
