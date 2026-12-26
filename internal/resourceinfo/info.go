// Package resourceinfo describes a read-only, protocol-independent gateway
// resource snapshot. It carries no session data or access permissions.
package resourceinfo

import "strings"

type Entry struct {
	Name     string `json:"name"`
	Group    string `json:"group"`
	Type     string `json:"type"`
	Address  string `json:"address,omitempty"`
	Protocol string `json:"protocol,omitempty"`
	Port     string `json:"port,omitempty"`
	Service  string `json:"service,omitempty"`
	Reason   string `json:"unavailable_reason,omitempty"`
	// BrowserURL is an optional launch target for a single web resource.
	// Keep paths and URL parameters out of catalog exports and search.
	BrowserURL string `json:"-"`
}

// Filter leaves the connection's original ordering and entries untouched.
func Filter(entries []Entry, query string) []Entry {
	query = strings.ToLower(strings.TrimSpace(query))
	if query == "" {
		return entries
	}
	result := make([]Entry, 0)
	for _, e := range entries {
		for _, v := range []string{e.Name, e.Group, e.Type, e.Address, e.Protocol, e.Port, e.Service, e.Reason} {
			if strings.Contains(strings.ToLower(v), query) {
				result = append(result, e)
				break
			}
		}
	}
	return result
}
