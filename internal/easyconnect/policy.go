package easyconnect

import (
	"context"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	diag "uneasyconnect/internal/diagnostic"
	"uneasyconnect/internal/resourceinfo"
)

type ResourceRule struct {
	Prefixes         []netip.Prefix
	Domain           string
	Protocol         byte
	MinPort, MaxPort uint16
}
type domainGrant struct {
	host    string
	rule    ResourceRule
	expires time.Time
}
type policyRecord struct {
	Name    string `xml:"name,attr"`
	Group   string `xml:"rc_grp_id,attr"`
	Attr    string `xml:"attr,attr"`
	ID      string `xml:"id,attr"`
	Type    string `xml:"type,attr"`
	Host    string `xml:"host,attr"`
	Port    string `xml:"port,attr"`
	Proto   string `xml:"proto,attr"`
	Service string `xml:"svc,attr"`
}

type ResourcePolicy struct {
	entries []resourceinfo.Entry
	// Per-record metadata for display only. Never used to authorize traffic.
	included []bool
	excluded map[string]bool
	counts   resourceCounts
	// Immutable after parsing. A limit can veto a grant, never create one.
	limits map[netip.Addr]map[uint16]bool
	view   *Resources

	learnMu  sync.Mutex // Serializes DNS grants and route callbacks, never packet readers.
	mu       sync.RWMutex
	rules    []ResourceRule
	dns      []netip.Addr
	grants   map[netip.Addr][]domainGrant
	addRoute func(netip.Addr) error
}

func parsePolicy(data []byte) (*ResourcePolicy, error) {
	return parsePolicyWithContext(context.Background(), data)
}

type resourceDocument struct {
	Groups  []resourceGroup `xml:"RcGroups>Group"`
	XMLName xml.Name        `xml:"Resource"`
	Records []policyRecord  `xml:"Rcs>Rc"`
}

func readResourceDocument(data []byte) (resourceDocument, error) {
	var doc resourceDocument
	if xml.Unmarshal(data, &doc) != nil {
		return doc, errors.New("invalid VPN resource XML")
	}
	return doc, nil
}

func parsePolicyWithContext(ctx context.Context, data []byte) (*ResourcePolicy, error) {
	doc, err := readResourceDocument(data)
	if err != nil {
		diag.Printf(ctx, "easyconnect.policy result=failed reason=invalid_xml")
		return nil, err
	}
	return compilePolicy(ctx, data, doc)
}

func compilePolicy(ctx context.Context, data []byte, doc resourceDocument) (applied *ResourcePolicy, err error) {
	r, err := parseResources(data)
	if err != nil {
		diag.Printf(ctx, "easyconnect.policy result=failed reason=invalid_resources")
		return nil, err
	}
	excluded, err := selectResources(data)
	if err != nil {
		diag.Printf(ctx, "easyconnect.policy result=failed reason=selection")
		return nil, err
	}
	p := &ResourcePolicy{included: make([]bool, len(doc.Records)), excluded: excluded, dns: r.DNS, grants: map[netip.Addr][]domainGrant{}}
	var endpoints policyEndpointLog
	// Later selection and DNS checks can still reject the entire policy.
	defer func() { endpoints.emit(ctx, applied) }()
	conflicts, ambiguous := 0, 0
	emptyPorts := 0
	for index, record := range doc.Records {
		if record.Type != "1" && record.Type != "2" {
			continue
		}
		var protocol byte
		switch record.Proto {
		case "", "-1":
			protocol = 0
			// An application link does not itself publish UDP or ICMP.
			if record.Type == "1" && record.Proto == "-1" {
				protocol = 6
			}
		case "0":
			protocol = 6
		case "1":
			protocol = 17
		case "2":
			protocol = 1
		default:
			continue
		}
		start := len(p.rules)
		firstConflict := 0
		if strings.Count(record.Host, ";") >= 4096 || strings.Count(record.Port, ";") >= 4096 {
			diag.Printf(ctx, "easyconnect.policy result=failed record=%d reason=too_many_items", index+1)
			return nil, fmt.Errorf("VPN 资源策略解析失败（第 %d 条）：资源项过多", index+1)
		}
		hosts := strings.Split(record.Host, ";")
		ports := strings.Split(record.Port, ";")
		// Keep errors and ordinary status messages independent of resource values.
		invalid := func(pos int, reason, message string) error {
			diag.Printf(ctx, "easyconnect.policy result=failed record=%d item=%d reason=%s", index+1, pos, reason)
			return fmt.Errorf("VPN 资源策略解析失败（第 %d 条，第 %d 项）：%s", index+1, pos, message)
		}
		if record.Port != "" && len(hosts) != len(ports) {
			return nil, invalid(min(len(hosts), len(ports))+1, "count_mismatch", "主机与端口数量不一致")
		}
		var tail resourceTail
		for i, host := range hosts {
			host = strings.TrimSpace(host)
			if host == "" {
				continue
			}
			uncertain := tail.ambiguous(host)
			rule := ResourceRule{Protocol: protocol, MinPort: 0, MaxPort: 65535}
			if record.Port != "" {
				lo, hi, ok := policyPortRange(ports[i])
				if !ok {
					return nil, invalid(i+1, "invalid_port_range", "独立端口或范围无效")
				}
				rule.MinPort, rule.MaxPort = lo, hi
			}
			if a, b, ok := strings.Cut(host, "~"); ok {
				first, e1 := netip.ParseAddr(a)
				last, e2 := netip.ParseAddr(b)
				if e1 != nil || e2 != nil || !first.Is4() || !last.Is4() || last.Less(first) {
					return nil, errors.New("invalid resource range")
				}
				rule.Prefixes = rangePrefixes(first, last)
			} else if prefix, e := netip.ParsePrefix(host); e == nil && prefix.Addr().Is4() {
				rule.Prefixes = []netip.Prefix{prefix.Masked()}
			} else {
				if strings.Contains(host, "://") {
					u, e := url.Parse(host)
					if e != nil {
						return nil, invalid(i+1, "invalid_url", "资源地址无效")
					}
					host = u.Host
				}
				host = strings.SplitN(host, "/", 2)[0]
				// An IPv6 literal without a port is not an IPv4 policy target.
				if strings.Contains(host, ":") {
					if ip, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")); err == nil && ip.Is6() {
						continue
					}
					h, port, e := net.SplitHostPort(host)
					if e != nil || h == "" {
						return nil, invalid(i+1, "invalid_host_port", "主机或端口格式无效")
					}
					host = h
					if port == "" {
						// Never inherit the default protocol or port range from a dangling colon.
						if record.Port == "" || record.Proto == "" {
							return nil, invalid(i+1, "missing_port_constraints", "主机端口为空，缺少独立端口或协议")
						}
						emptyPorts++
					} else {
						n, e := strconv.ParseUint(port, 10, 16)
						if e != nil {
							return nil, invalid(i+1, "invalid_inline_port", "主机端口无效")
						}
						// An inline port can narrow the gateway range, never override it.
						if uint16(n) < rule.MinPort || uint16(n) > rule.MaxPort {
							// Finish validating the entire record before considering
							// recovery. This pair must never generate a rule.
							if firstConflict == 0 {
								firstConflict = i + 1
							}
							conflicts++
							continue
						}
						rule.MinPort, rule.MaxPort = uint16(n), uint16(n)
					}
				}
				if ip, e := netip.ParseAddr(host); e == nil && ip.Is4() {
					rule.Prefixes = []netip.Prefix{netip.PrefixFrom(ip, 32)}
				} else {
					rule.Domain = strings.ToLower(strings.TrimSuffix(host, "."))
				}
			}
			if uncertain {
				// A semicolon inside a URL cannot confer another grant.
				ambiguous++
				continue
			}
			p.rules = append(p.rules, rule)
		}
		if excluded[record.ID] {
			p.rules = p.rules[:start]
		}
		p.included[index] = len(p.rules) > start
		if firstConflict != 0 {
			endpoints.collect(index+1, protocol, record.Service, hosts, ports)
			if !p.limitRecord(record, hosts, ports, p.rules[start:]) {
				return nil, invalid(firstConflict, "port_conflict", "主机端口不在独立端口范围内")
			}
		}
	}
	if ambiguous > 0 {
		diag.Printf(ctx, "easyconnect.policy omitted_ambiguous=%d", ambiguous)
	}
	if p.Restricted() || len(excluded) > 0 {
		if err := p.finishSelection(ctx, doc.Records, r, excluded, conflicts); err != nil {
			return nil, err
		}
		r = *p.view
	}
	for host, ips := range r.Hosts {
		for _, ip := range ips {
			if err := p.Learn(host, ip, 86400); err != nil {
				diag.Printf(ctx, "easyconnect.policy result=failed reason=static_dns")
				return nil, err
			}
		}
	}
	diag.Printf(ctx, "easyconnect.policy result=ok rules=%d empty_inline_ports=%d", len(p.rules), emptyPorts)
	return p, nil
}

func policyPortRange(port string) (uint16, uint16, bool) {
	a, b, ok := strings.Cut(port, "~")
	if !ok {
		b = a
	}
	lo, e1 := strconv.ParseUint(a, 10, 16)
	hi, e2 := strconv.ParseUint(b, 10, 16)
	return uint16(lo), uint16(hi), e1 == nil && e2 == nil && lo <= hi
}

func domainMatches(pattern, name string) bool {
	pattern = strings.TrimSuffix(strings.ToLower(pattern), ".")
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	if strings.HasPrefix(pattern, "*.") || strings.HasPrefix(pattern, ".") {
		suffix := strings.TrimPrefix(strings.TrimPrefix(pattern, "*"), ".")
		return name == suffix || strings.HasSuffix(name, "."+suffix)
	}
	return pattern == name
}
func (p *ResourcePolicy) Allow(packet []byte) bool {
	if len(packet) < 20 || packet[0]>>4 != 4 {
		return false
	}
	h := int(packet[0]&15) * 4
	if h < 20 || h > len(packet) || int(binary.BigEndian.Uint16(packet[2:4])) != len(packet) {
		return false
	}
	// Without fragment reassembly non-first fragments have no verifiable ports.
	if binary.BigEndian.Uint16(packet[6:8])&0x3fff != 0 {
		return false
	}
	proto := packet[9]
	if proto != 1 && proto != 6 && proto != 17 {
		return false
	}
	port := uint16(0)
	if proto != 1 {
		if len(packet) < h+4 {
			return false
		}
		port = binary.BigEndian.Uint16(packet[h+2 : h+4])
	}
	return p.AllowsDestination(netip.AddrFrom4([4]byte(packet[16:20])), proto, port)
}

// AllowsDestination checks the same grants when selecting a TUN member
// before its private stack has constructed a packet.
func (p *ResourcePolicy) AllowsDestination(ip netip.Addr, proto byte, port uint16) bool {
	if !ip.Is4() || (proto != 1 && proto != 6 && proto != 17) {
		return false
	}
	// Apply the endpoint veto before DNS, subnet and learned-domain grants.
	if allowed, limited := p.limits[ip]; limited && (proto != 6 || !allowed[port]) {
		return false
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	for _, dns := range p.dns {
		if ip == dns && (proto == 6 || proto == 17) && port == 53 {
			return true
		}
	}
	matches := func(r ResourceRule) bool {
		return (r.Protocol == 0 || r.Protocol == proto) && (proto == 1 || port >= r.MinPort && port <= r.MaxPort)
	}
	for _, r := range p.rules {
		if matches(r) {
			for _, prefix := range r.Prefixes {
				if prefix.Contains(ip) {
					return true
				}
			}
		}
	}
	for _, g := range p.grants[ip] {
		if time.Now().Before(g.expires) && matches(g.rule) {
			return true
		}
	}
	return false
}
func (p *ResourcePolicy) SetRouteHandler(fn func(netip.Addr) error) {
	p.learnMu.Lock()
	defer p.learnMu.Unlock()
	p.addRoute = fn
}

// A failed route affects this answer only. Preserve the cause for callers
// that learn addresses directly instead of reading DNS replies from the tunnel.
type dnsRouteError struct{ error }

func (e *dnsRouteError) Unwrap() error { return e.error }

func (p *ResourcePolicy) Learn(domain string, ip netip.Addr, ttl uint32) error {
	domain = strings.TrimSuffix(strings.ToLower(domain), ".")
	if p.view != nil {
		// Never replace a guarded static destination by learning another IP.
		pinned := p.view.Hosts[strings.TrimSuffix(strings.ToLower(domain), ".")]
		if p.RestrictedDNS(pinned) && !slices.Contains(pinned, ip) {
			return nil
		}
		if _, limited := p.limits[ip]; limited {
			return nil
		}
	}
	if !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return nil
	}
	p.learnMu.Lock()
	defer p.learnMu.Unlock()
	now := time.Now()
	var grants []domainGrant
	for _, r := range p.rules {
		if r.Domain != "" && domainMatches(r.Domain, domain) {
			grants = append(grants, domainGrant{rule: r, expires: now.Add(time.Duration(max(ttl, 1)) * time.Second), host: domain})
		}
	}
	if len(grants) == 0 {
		return nil
	}
	if _, ok := p.grants[ip]; !ok && len(p.grants) >= 4096 {
		// TUN grants are reaped by ExpireRoutes only after route cleanup.
		if p.addRoute == nil {
			p.prune(now, nil)
		}
		if len(p.grants) >= 4096 {
			return errors.New("VPN domain address limit exceeded")
		}
	}
	if len(p.grants[ip]) >= 4096 && !slices.ContainsFunc(p.grants[ip], func(g domainGrant) bool { return g.host == domain || !now.Before(g.expires) }) {
		return errors.New("VPN domain grant limit exceeded")
	}
	if p.addRoute != nil {
		if err := p.addRoute(ip); err != nil {
			return &dnsRouteError{err}
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	current := p.grants[ip][:0]
	for _, g := range p.grants[ip] {
		if now.Before(g.expires) && g.host != domain {
			current = append(current, g)
		}
	}
	p.grants[ip] = append(current, grants...)
	return nil
}

// ExpireRoutes serializes expiry with new grants. A failed removal keeps
// a tombstone for retry, never an authorization for expired traffic.
func (p *ResourcePolicy) ExpireRoutes(now time.Time, remove func(netip.Addr) error) {
	p.learnMu.Lock()
	defer p.learnMu.Unlock()
	p.prune(now, remove)
}

func (p *ResourcePolicy) prune(now time.Time, remove func(netip.Addr) error) {
	for ip, values := range p.grants {
		if !slices.ContainsFunc(values, func(g domainGrant) bool { return !now.Before(g.expires) }) {
			continue
		}
		expired := !slices.ContainsFunc(values, func(g domainGrant) bool { return now.Before(g.expires) })
		if expired && remove != nil && remove(ip) != nil {
			continue
		}
		p.mu.Lock()
		if expired {
			delete(p.grants, ip)
		} else {
			p.grants[ip] = slices.DeleteFunc(values, func(g domainGrant) bool { return !now.Before(g.expires) })
		}
		p.mu.Unlock()
	}
}

// ObserveDNS accepts answers only from configured VPN DNS servers, port 53.
func (p *ResourcePolicy) ObserveDNS(packet []byte) error {
	if len(packet) < 28 || packet[0]>>4 != 4 || packet[9] != 17 {
		return nil
	}
	h := int(packet[0]&15) * 4
	if h < 20 || len(packet) < h+8 || binary.BigEndian.Uint16(packet[h:h+2]) != 53 {
		return nil
	}
	if binary.BigEndian.Uint16(packet[6:8])&0x3fff != 0 {
		return nil
	}
	source := netip.AddrFrom4([4]byte(packet[12:16]))
	valid := false
	for _, ip := range p.dns {
		if ip == source {
			valid = true
		}
	}
	if !valid {
		return nil
	}
	var msg dnsmessage.Message
	if msg.Unpack(packet[h+8:]) != nil || !msg.Header.Response || msg.Header.RCode != dnsmessage.RCodeSuccess {
		return nil
	}
	for _, q := range msg.Questions {
		names := map[string]bool{strings.ToLower(q.Name.String()): true}
		for i := 0; i < len(msg.Answers); i++ {
			for _, a := range msg.Answers {
				if c, ok := a.Body.(*dnsmessage.CNAMEResource); ok && names[strings.ToLower(a.Header.Name.String())] {
					names[strings.ToLower(c.CNAME.String())] = true
				}
			}
		}
		for _, a := range msg.Answers {
			if ip, ok := a.Body.(*dnsmessage.AResource); ok && names[strings.ToLower(a.Header.Name.String())] {
				if err := p.Learn(q.Name.String(), netip.AddrFrom4(ip.A), a.Header.TTL); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (p *ResourcePolicy) SetDNS(servers []netip.Addr) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.dns = append([]netip.Addr{}, servers...)
}

// MatchesDomain checks the original gateway grant without resolving a name
// or learning an address. DNS has no service port, so protocol zero asks
// only whether this name needs service selection when a flow arrives.
func (p *ResourcePolicy) MatchesDomain(host string, proto byte, port uint16) bool {
	for _, r := range p.rules {
		if r.Domain == "" || !domainMatches(r.Domain, host) {
			continue
		}
		if proto == 0 || (r.Protocol == 0 || r.Protocol == proto) && (proto == 1 || port >= r.MinPort && port <= r.MaxPort) {
			return true
		}
	}
	return false
}

// AllowsTCPResource checks the original SOCKS target. DNS exceptions and
// learned domain addresses are never independent IP grants.
func (p *ResourcePolicy) AllowsTCPResource(host string, port uint16) bool {
	if p == nil || port == 0 {
		return false
	}
	ip, _ := netip.ParseAddr(host)
	if !ip.IsValid() {
		return p.MatchesDomain(host, 6, port)
	}
	if ports, limited := p.limits[ip]; limited && !ports[port] {
		return false
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	for _, r := range p.rules {
		if r.Protocol != 0 && r.Protocol != 6 || port < r.MinPort || port > r.MaxPort {
			continue
		}
		for _, prefix := range r.Prefixes {
			if prefix.Contains(ip) {
				return true
			}
		}
	}
	return false
}

// Keep only the immutable, selected grants and endpoint vetoes when offline.
func (p *ResourcePolicy) TCPMatcher() func(string, uint16) bool {
	return (&ResourcePolicy{rules: p.rules, limits: p.limits}).AllowsTCPResource
}
