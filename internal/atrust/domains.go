package atrust

import (
	"strings"

	"uneasyconnect/internal/atrustref/client/atrust/auth"
)

// Domain omits login URLs, tickets and per-request browser state.
type Domain struct{ ID, Label string }

func (c *Client) collectDomains(infos []auth.AuthInfo) {
	if c.method == "portal" || c.method == "one_key" {
		return
	}
	seen := map[string]bool{}
	counts := map[string]int{}
	for _, item := range infos {
		id := item.LoginDomain
		if item.AuthType != AuthType(c.method) || seen[id] || item.ExternalLoginError() != nil {
			continue
		}
		seen[id] = true
		label := strings.TrimSpace(displayLabel(item.AuthName))
		if label == "" {
			label = strings.TrimSpace(displayLabel(id))
		}
		if label == "" {
			label = "默认入口"
		}
		counts[label]++
		c.domains = append(c.domains, Domain{ID: id, Label: label})
	}
	for i, d := range c.domains {
		if counts[d.Label] > 1 {
			id := displayLabel(d.ID)
			if id == "" {
				id = "默认"
			}
			c.domains[i].Label += " (" + id + ")"
		}
		if d.ID == "" {
			c.domains[i].Label += "（仅本次）"
		}
	}
}

func (c *Client) Domains() []Domain    { return c.domains }
func (c *Client) ReusedLogin() bool    { return c.login.Reused }
func (c *Client) RememberChoice() bool { return c.rememberDomain }
