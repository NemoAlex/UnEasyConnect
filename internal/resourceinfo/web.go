package resourceinfo

import (
	"net/url"
	"strconv"
	"strings"
	"unicode"
)

// WebURL keeps the path of a single direct portal link. Never forward login
// parameters, fragments or embedded credentials to an external browser.
func WebURL(raw string) *url.URL {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil || u.Hostname() == "" ||
		strings.ContainsAny(u.Host, ";,*") || strings.HasSuffix(u.Host, ":") ||
		strings.ContainsAny(raw, "\\ \t\n\r") || strings.Contains(u.Path, "://") ||
		strings.IndexFunc(u.Host, func(r rune) bool { return !unicode.IsPrint(r) || unicode.IsSpace(r) }) >= 0 {
		return nil
	}
	if port := u.Port(); port != "" {
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return nil
		}
	}
	u.RawQuery, u.Fragment, u.ForceQuery = "", "", false
	return u
}
