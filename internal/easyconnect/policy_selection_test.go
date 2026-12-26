package easyconnect

import (
	"maps"
	"net/netip"
	"strings"
	"testing"
)

func TestSelectResources(t *testing.T) {
	const rcs = `<Rcs><Rc id="A-.1"/><Rc id="A_2"/><Rc id="a_2"/></Rcs>`
	const browser = `<Internet tempbuf="0" history="0" tables="0" cookies="0"/>`
	const desktop = `<DesktopFormat safedesk="redacted" com="redacted" infrared="redacted"
		bluetooth="redacted" printer="redacted" changedesk="redacted" register_un_mon="redacted"
		safedesk_local_transport="redacted" rapp_in_safedesk="redacted"/>`
	for _, tc := range []struct {
		name, body string
		excluded   map[string]bool
	}{
		{"absent", rcs + `<Dns dnsserver="192.0.2.53"/>`, nil},
		{"empty", rcs + "<SD>\n<!-- no controls -->\n</SD>", nil},
		{"disabled", rcs + `<SD><Global enable="0"/></SD>`, nil},
		{"disabled_list", rcs + `<SD><Global enable="0"/><rclist rclist=""/></SD>`, nil},
		{"disabled_desktop", rcs + `<SD>
			<Global enable="0" SDRedirectFile="private-value"/>
			<Policy id="A_2"/>` + desktop + browser + `
			<iplist iplist=""/><rclist rclist=""/>
		</SD>`, nil},
		{"controls_last", `<SD><iplist iplist=""/><rclist rclist=""/><DesktopFormat/>
			<Policy id="A-.1"/><Global SDRedirectFile="" enable="0"/></SD>` + rcs, nil},
		{"active", rcs + `<SD><Global enable="1"/><rclist rclist="a_2"/></SD>`, map[string]bool{"a_2": true}},
		{"repeated_references", `<SD><rclist rclist="A_2,A-.1,A_2"/>` + browser +
			`<Global enable="1"/></SD>` + rcs, map[string]bool{"A_2": true, "A-.1": true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			xml := `<?xml version="1.0" encoding="UTF-8"?><Resource>` + tc.body + `</Resource>`
			got, err := selectResources([]byte(xml))
			if err != nil || (got == nil) != (tc.excluded == nil) || !maps.Equal(got, tc.excluded) {
				t.Fatalf("selection = %v, %v, want %v", got, err, tc.excluded)
			}
		})
	}
}

func TestSelectResourcesRejectsAmbiguity(t *testing.T) {
	const off = `<Global enable="0"/>`
	const on = `<Global enable="1"/>`
	const empty = `<iplist iplist=""/><rclist rclist=""/>`
	const list = `<rclist rclist="private-id"/>`
	for _, tc := range []struct{ name, children string }{
		{"unknown_control", off + empty + `<Other/>`},
		{"missing_global", list},
		{"missing_enable", `<Global/>` + list},
		{"unknown_enable", `<Global enable="false"/>` + list},
		{"missing_list", on},
		{"missing_list_value", on + `<rclist/>`},
		{"active_empty", on + empty},
		{"disabled_nonempty", off + list},
		{"ip_exclusions", off + `<iplist iplist="192.0.2.17"/><rclist rclist=""/>`},
		{"active_ip_exclusions", on + list + `<iplist iplist="192.0.2.17"/>`},
		{"missing_ip_value", off + `<iplist/>`},
		{"incomplete_metadata", off + `<Policy id="private-id"/>`},
		{"active_metadata", on + list + `<Policy id="private-id"/>`},
		{"duplicate_control_at_end", off + empty + `<Policy id="private-id"/><DesktopFormat/>` + on},
		{"duplicate_reference_node", on + list + list},
		{"duplicate_metadata_node", off + empty + `<DesktopFormat/><DesktopFormat/>`},
		{"duplicate_attribute", `<Global enable="0" enable="1"/>` + empty},
		{"control_on_global", `<Global enable="0" rclist="private-id"/>` + empty},
		{"control_on_list", off + `<rclist rclist="" enable="1"/>`},
		{"control_on_policy", off + empty + `<Policy id="private-id" enable="1"/>`},
		{"control_on_internet", off + empty + `<Internet rclist="private-id"/>`},
		{"invalid_internet_flag", off + empty + `<Internet cookies="private-value"/>`},
		{"control_on_desktop", off + empty + `<DesktopFormat iplist="192.0.2.17"/>`},
		{"unknown_desktop_setting", off + empty + `<DesktopFormat printer="0" custom="private"/>`},
		{"duplicate_desktop_setting", off + empty + `<DesktopFormat printer="0" printer="1"/>`},
		{"misplaced_desktop_setting", off + empty + `<Policy id="private-id" printer="0"/>`},
		{"nested", off + empty + `<Internet><Global enable="1"/></Internet>`},
		{"text", off + empty + "private-text"},
		{"alias", off + empty + `<RCList rclist="private-id"/>`},
		{"empty_first", on + `<rclist rclist=",a"/>`},
		{"empty_middle", on + `<rclist rclist="a,,b"/>`},
		{"empty_last", on + `<rclist rclist="a,"/>`},
		{"whitespace", on + `<rclist rclist="a, b"/>`},
		{"delimiter", on + `<rclist rclist="a;b"/>`},
		{"invalid_id", on + `<rclist rclist="private-id,private/address"/>`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkSelectionRejected(t, "<Resource><Rcs/><SD>"+tc.children+"</SD></Resource>")
		})
	}
}

func TestSelectResourcesRejectsInvalidDocument(t *testing.T) {
	for _, doc := range []string{
		`<Resource/>`,
		`<Other><Rcs/></Other>`,
		`<Resource><Rcs/><Rcs/></Resource>`,
		`<Resource><Rcs/><Rc id="private-id"/></Resource>`,
		`<Resource><Rcs/><Resource/></Resource>`,
		`<Resource><Rcs/><SD/><SD/></Resource>`,
		`<Resource><Rcs/><sd/></Resource>`,
		`<Resource><Rcs/><S_D/></Resource>`,
		`<Resource enable="1"><Rcs/></Resource>`,
		`<Resource><Rcs/><Other rc_list="private-id"/></Resource>`,
		`<Resource><Rcs/><IP-List/></Resource>`,
		`<Resource><Rcs/><SD enable="0"/></Resource>`,
		`<Resource><Rcs/><Other><SD/></Other></Resource>`,
		`<Resource><Rcs/><Global enable="1"/></Resource>`,
		`<Resource><Rcs/><SD/><Other rclist="private-id"/></Resource>`,
		`<Resource><Rcs><Rc id="1" id="2"/></Rcs></Resource>`,
		`<Resource><Rcs/><SD xmlns="urn:private"/></Resource>`,
		`<Resource><Rcs/><SD><Global enable="0" x:enable="1"/></SD></Resource>`,
		`<Resource><Rcs/><SD><?private instruction?></SD></Resource>`,
		`<!DOCTYPE private><Resource><Rcs/></Resource>`,
		`<Resource><Rcs/></Resource><Resource/>`,
		`<Resource><Rcs/></Resource>private-text`,
		`<Resource><Rcs/><SD><Global enable="0"/></SD><private-unclosed>`,
	} {
		checkSelectionRejected(t, doc)
	}
}

func checkSelectionRejected(t *testing.T, doc string) {
	t.Helper()
	got, err := selectResources([]byte(doc))
	if got != nil || err != errResourceSelection {
		t.Fatal("expected a fixed, redacted error without partial selections")
	}
}

func TestValidResourceID(t *testing.T) {
	for _, id := range []string{"0", "Abc_0.1-Z", strings.Repeat("a", 128)} {
		if !validResourceID(id) {
			t.Error("valid ID rejected")
		}
	}
	for _, id := range []string{"", " a", "b ", "a\nb", "a\n", "a\x00", "中文", "a,b", "a/b", strings.Repeat("x", 129)} {
		if validResourceID(id) {
			t.Error("invalid ID accepted")
		}
	}
}

func TestUnifiedOriginalResource(t *testing.T) {
	p, err := parsePolicy([]byte(`<Resource><Rcs>
 <Rc id="a" type="2" host="*.inside.example" proto="0" port="443"/>
 <Rc id="b" type="2" host="10.0.0.0/8" proto="0" port="80~81"/>
 <Rc id="c" type="2" host="udp.example" proto="1" port="443"/>
 <Rc id="d" type="2" host="disabled.example" proto="0" port="443"/>
 </Rcs><SD><Global enable="1"/><rclist rclist="d"/></SD></Resource>`))
	if err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("192.0.2.22")
	if err = p.Learn("a.inside.example", ip, 300); err != nil {
		t.Fatal(err)
	}
	p.SetDNS([]netip.Addr{ip})
	p.limits = map[netip.Addr]map[uint16]bool{netip.MustParseAddr("10.1.1.1"): {80: true}}
	for _, tc := range []struct {
		host string
		port uint16
		want bool
	}{
		{"a.inside.example", 443, true}, {"a.inside.example", 80, false}, {"otherinside.example", 443, false},
		{"10.2.1.1", 81, true}, {"10.1.1.1", 81, false}, {"10.1.1.1", 80, true},
		{"udp.example", 443, false}, {"disabled.example", 443, false}, {ip.String(), 443, false}, {ip.String(), 53, false},
	} {
		if p.TCPMatcher()(tc.host, tc.port) != tc.want {
			t.Error(tc)
		}
	}
}
