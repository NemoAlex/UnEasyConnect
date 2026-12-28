package easyconnect

import (
	"encoding/binary"
	"encoding/xml"
	"errors"
	"math/bits"
	"net"
	"net/netip"
	"net/url"
	"strings"

	"uneasyconnect/internal/protocol"
)

type Resources = protocol.Resources

func (c *Client) Resources() (Resources, error) {
	if c.resourceView != nil {
		return copyForPlan(c.resourceView), nil
	}
	return parseResources(c.resources)
}
func parseResources(data []byte) (Resources, error) {
	var doc struct {
		XMLName xml.Name `xml:"Resource"`
		Records []struct {
			Type string `xml:"type,attr"`
			Host string `xml:"host,attr"`
		} `xml:"Rcs>Rc"`
		DNS struct {
			Servers string `xml:"dnsserver,attr"`
			Data    string `xml:"data,attr"`
		} `xml:"Dns"`
	}
	var result Resources
	if err := xml.Unmarshal(data, &doc); err != nil {
		return result, errors.New("invalid VPN resource XML")
	}
	for _, record := range doc.Records {
		if record.Type != "1" && record.Type != "2" {
			continue
		}
		for _, host := range strings.Split(record.Host, ";") {
			host = strings.TrimSpace(host)
			if host == "" {
				continue
			}
			if a, b, ok := strings.Cut(host, "~"); ok {
				first, e1 := netip.ParseAddr(a)
				last, e2 := netip.ParseAddr(b)
				if e1 != nil || e2 != nil || !first.Is4() || !last.Is4() || last.Less(first) {
					return result, errors.New("invalid VPN address range")
				}
				result.Routes = append(result.Routes, rangePrefixes(first, last)...)
				continue
			}
			if p, err := netip.ParsePrefix(host); err == nil && p.Addr().Is4() {
				result.Routes = append(result.Routes, p.Masked())
				continue
			}
			if strings.Contains(host, "://") {
				u, err := url.Parse(host)
				if err != nil {
					continue
				}
				host = u.Hostname()
			} else {
				host = strings.SplitN(host, "/", 2)[0]
				if h, _, err := net.SplitHostPort(host); err == nil {
					host = h
				}
			}
			if ip, err := netip.ParseAddr(host); err == nil {
				if ip.Is4() {
					result.Routes = append(result.Routes, netip.PrefixFrom(ip, 32))
				}
				continue
			}
			host = strings.TrimPrefix(host, "*.")
			host = strings.TrimPrefix(host, ".")
			if host != "" {
				result.Domains = append(result.Domains, host)
			}
		}
	}
	for _, s := range strings.Split(doc.DNS.Servers, ";") {
		ip, err := netip.ParseAddr(strings.TrimSpace(s))
		if err == nil && ip.Is4() && !ip.IsUnspecified() {
			result.DNS = append(result.DNS, ip)
		}
	}
	// Static DNS resource mappings also identify destinations that need routes.
	for _, entry := range strings.Split(doc.DNS.Data, ";") {
		fields := strings.Split(entry, ":")
		if len(fields) != 3 {
			continue
		}
		ip, err := netip.ParseAddr(fields[2])
		host, hostErr := NormalizeHost(fields[1])
		if err == nil && ValidHostIP(ip) && hostErr == nil {
			if result.Hosts == nil {
				result.Hosts = make(map[string][]netip.Addr)
			}
			result.Hosts[host] = append(result.Hosts[host], ip)
			result.Routes = append(result.Routes, netip.PrefixFrom(ip, 32))
			result.Domains = append(result.Domains, host)
		}
	}
	return result, nil
}
func rangePrefixes(first, last netip.Addr) []netip.Prefix {
	a, b := first.As4(), last.As4()
	start, end := uint64(binary.BigEndian.Uint32(a[:])), uint64(binary.BigEndian.Uint32(b[:]))
	var out []netip.Prefix
	for start <= end {
		power := bits.TrailingZeros32(uint32(start))
		for uint64(1)<<power > end-start+1 {
			power--
		}
		var ip [4]byte
		binary.BigEndian.PutUint32(ip[:], uint32(start))
		out = append(out, netip.PrefixFrom(netip.AddrFrom4(ip), 32-power))
		start += uint64(1) << power
	}
	return out
}
