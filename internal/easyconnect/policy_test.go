package easyconnect

import (
	"encoding/binary"
	"fmt"
	"golang.org/x/net/dns/dnsmessage"
	"net/netip"
	"testing"
	"time"
)

func policyPacket(ip string, proto byte, port uint16) []byte {
	b := make([]byte, 28)
	b[0] = 0x45
	b[9] = proto
	binary.BigEndian.PutUint16(b[2:4], 28)
	a := netip.MustParseAddr(ip).As4()
	copy(b[16:20], a[:])
	binary.BigEndian.PutUint16(b[22:24], port)
	return b
}
func TestResourcePolicyPortsAndDomains(t *testing.T) {
	p, e := parsePolicy([]byte(`<Resource><Rcs><Rc type="1" proto="0" host="10.0.0.1;*.internal.test" port="443~443;80~80"/></Rcs></Resource>`))
	if e != nil {
		t.Fatal(e)
	}
	if !p.Allow(policyPacket("10.0.0.1", 6, 443)) || p.Allow(policyPacket("10.0.0.1", 17, 443)) || p.Allow(policyPacket("10.0.0.1", 6, 80)) {
		t.Fatal("protocol/port policy")
	}
	if !p.MatchesDomain("app.internal.test", 0, 0) || !p.TCPMatcher()("app.internal.test", 80) ||
		p.MatchesDomain("app.internal.test", 17, 80) || p.MatchesDomain("app.internal.test", 6, 443) ||
		p.MatchesDomain("internal.test.evil", 0, 0) {
		t.Fatal("domain scope or service authorization")
	}
	calls := 0
	p.SetRouteHandler(func(netip.Addr) error { calls++; return nil })
	ip := netip.MustParseAddr("10.0.1.2")
	if e = p.Learn("app.internal.test", ip, 60); e != nil {
		t.Fatal(e)
	}
	if calls != 1 || !p.Allow(policyPacket(ip.String(), 6, 80)) || p.Allow(policyPacket(ip.String(), 6, 443)) {
		t.Fatal("domain authorization")
	}
	_ = p.Learn("internal.test.evil", netip.MustParseAddr("10.0.1.3"), 60)
	if calls != 1 {
		t.Fatal("domain suffix confusion")
	}
	b := policyPacket("10.0.0.1", 6, 443)
	b[7] = 1
	if p.Allow(b) {
		t.Fatal("fragment accepted without ports")
	}
}
func TestDNSLearning(t *testing.T) {
	p, e := parsePolicy([]byte(`<Resource><Rcs><Rc type="1" proto="0" host="app.internal.test" port="443~443"/></Rcs><Dns dnsserver="10.0.0.53"/></Resource>`))
	if e != nil {
		t.Fatal(e)
	}
	name := dnsmessage.MustNewName("app.internal.test.")
	m := dnsmessage.Message{Header: dnsmessage.Header{Response: true}, Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}, Answers: []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: name, Class: dnsmessage.ClassINET, Type: dnsmessage.TypeA, TTL: 60}, Body: &dnsmessage.AResource{A: [4]byte{10, 0, 0, 99}}}}}
	payload, e := m.Pack()
	if e != nil {
		t.Fatal(e)
	}
	b := append(policyPacket("10.0.0.1", 17, 20000), payload...)
	copy(b[12:16], []byte{10, 0, 0, 53})
	binary.BigEndian.PutUint16(b[20:22], 53)
	binary.BigEndian.PutUint16(b[2:4], uint16(len(b)))
	if e = p.ObserveDNS(b); e != nil {
		t.Fatal(e)
	}
	if !p.Allow(policyPacket("10.0.0.99", 6, 443)) {
		t.Fatal("DNS answer not authorized")
	}
}

func TestDNSLearningCaseInsensitive(t *testing.T) {
	for _, cname := range []bool{false, true} {
		t.Run(fmt.Sprintf("cname=%v", cname), func(t *testing.T) {
			p, err := parsePolicy([]byte(`<Resource><Rcs><Rc type="1" proto="0" host="app.internal.test" port="443~443"/></Rcs><Dns dnsserver="10.0.0.53"/></Resource>`))
			if err != nil {
				t.Fatal(err)
			}
			name := dnsmessage.MustNewName("APP.Internal.Test.")
			answerName := dnsmessage.MustNewName("app.internal.TEST.")
			var answers []dnsmessage.Resource
			if cname {
				answers = append(answers, dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: answerName, Class: dnsmessage.ClassINET, Type: dnsmessage.TypeCNAME, TTL: 300}, Body: &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("Backend.Internal.Test.")}})
				answerName = dnsmessage.MustNewName("BACKEND.internal.test.")
			}
			answers = append(answers, dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: answerName, Class: dnsmessage.ClassINET, Type: dnsmessage.TypeA, TTL: 300}, Body: &dnsmessage.AResource{A: [4]byte{10, 0, 0, 99}}})
			msg := dnsmessage.Message{Header: dnsmessage.Header{Response: true}, Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}, Answers: answers}
			routes := 0
			p.SetRouteHandler(func(netip.Addr) error { routes++; return nil })
			if err := p.ObserveDNS(dnsPolicyReply(t, msg)); err != nil {
				t.Fatal(err)
			}
			if routes != 1 || !p.Allow(policyPacket("10.0.0.99", 6, 443)) {
				t.Fatal("mixed-case answer did not authorize and route the resource")
			}
			if p.Allow(policyPacket("10.0.0.99", 6, 80)) {
				t.Fatal("domain learning widened port permission")
			}
		})
	}
}

func dnsPolicyReply(t *testing.T, msg dnsmessage.Message) []byte {
	t.Helper()
	payload, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	packet := append(policyPacket("10.0.0.1", 17, 20000), payload...)
	copy(packet[12:16], []byte{10, 0, 0, 53})
	binary.BigEndian.PutUint16(packet[20:22], 53)
	binary.BigEndian.PutUint16(packet[24:26], uint16(8+len(payload)))
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	return packet
}

func TestDNSGrantUsesResponseTTL(t *testing.T) {
	for _, ttl := range []uint32{5, 300} {
		t.Run(fmt.Sprint(ttl), func(t *testing.T) {
			p, err := parsePolicy([]byte(`<Resource><Rcs><Rc type="1" proto="0" host="app.internal.test" port="443~443"/></Rcs><Dns dnsserver="10.0.0.53"/></Resource>`))
			if err != nil {
				t.Fatal(err)
			}
			name := dnsmessage.MustNewName("app.internal.test.")
			msg := dnsmessage.Message{Header: dnsmessage.Header{Response: true}, Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}, Answers: []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: ttl}, Body: &dnsmessage.AResource{A: [4]byte{10, 0, 0, 99}}}}}
			before := time.Now()
			if err := p.ObserveDNS(dnsPolicyReply(t, msg)); err != nil {
				t.Fatal(err)
			}
			ip := netip.MustParseAddr("10.0.0.99")
			grant := p.grants[ip][0]
			if grant.expires.Before(before.Add(time.Duration(ttl)*time.Second)) || grant.expires.After(time.Now().Add(time.Duration(ttl)*time.Second)) {
				t.Fatalf("grant expiry does not match TTL %d: %v", ttl, grant.expires)
			}
			grant.expires = time.Now().Add(-time.Second)
			p.grants[ip][0] = grant
			if p.Allow(policyPacket(ip.String(), 6, 443)) {
				t.Fatal("expired DNS grant still allows packets")
			}
		})
	}
}
