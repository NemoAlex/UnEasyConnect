package atrust

import (
	"context"
	"errors"
	"fmt"
	"net"
	"testing"

	"inet.af/netaddr"
	"uneasyconnect/internal/atrustspa"
)

type spaTestUnderlay struct {
	pinTestDialer
	dial       func(context.Context, string, string) (net.Conn, error)
	configured bool
}

func (d *spaTestUnderlay) SPAEnabled() bool { return true }

type disabledSPAUnderlay struct{ spaTestUnderlay }

func (*disabledSPAUnderlay) SPAEnabled() bool { return false }

func (d *spaTestUnderlay) ConfigureSPANodes(map[string]NodeGroup) error {
	d.configured = true
	return nil
}
func (d *spaTestUnderlay) DialNodeContext(ctx context.Context, network, address, target string) (net.Conn, error) {
	if host, _, _ := net.SplitHostPort(address); host != "example.com" {
		return nil, errors.New("lost node identity")
	}
	return d.dial(ctx, network, target)
}

func TestSPARejectFailedNodeLists(t *testing.T) {
	for _, body := range []string{
		`{"data":{"appList":{"code":0}}}`,
		`{"code":-1,"data":{"appList":{"code":0}}}`,
		`{"code":0,"data":{"appList":{"code":1}}}`,
	} {
		d := new(spaTestUnderlay)
		c := NewClient(ClientOptions{UnderlayDialer: d})
		err := c.parseResource([]byte(body))
		c.Close()
		if err == nil || d.configured {
			t.Error("accepted failed resource response")
		}
	}
}

func TestSPAStatusOnlyCheckedWhenEnabled(t *testing.T) {
	for _, tc := range []struct {
		name, top, app string
		allowed        bool
	}{
		{"success", "0", "0", true},
		{"optional nested code", "0", "null", true},
		{"quoted top", `"0"`, "0", false},
		{"quoted nested", "0", `"0"`, false},
		{"wrong type", "true", "0", false},
		{"missing", "null", "0", false},
		{"denied", "0", "75500002", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := []byte(fmt.Sprintf(`{"code":%s,"data":{"appList":{"code":%s,"data":{"config":{"nodeGroupConf":{
				"nodeGroupList":[{"id":"a","addressInfo":[{"type":"wan","address":"node.example:441"}]}]}}}}}}`, tc.top, tc.app))
			off := new(disabledSPAUnderlay)
			plain := &Client{underlayDialer: off}
			if err := plain.parseResource(raw); err != nil || off.configured || len(plain.NodeGroups["a"].WAN) != 1 {
				t.Fatalf("SPA disabled changed legacy parsing: %v", err)
			}
			on := new(spaTestUnderlay)
			protected := &Client{underlayDialer: on}
			err := protected.parseResource(raw)
			if (err == nil) != tc.allowed || on.configured != tc.allowed {
				t.Fatalf("initial SPA configured=%t err=%v", on.configured, err)
			}
			_, err = SPANodeGroups(raw, "gateway.example")
			if (err == nil) != tc.allowed {
				t.Fatalf("refresh SPA err=%v", err)
			}
		})
	}
}

func TestSPADisabledPreservesNodeRouteExclusions(t *testing.T) {
	raw := []byte(`{"data":{"appList":{"data":{
		"appInfo":[{"apps":[{"accessModel":"L3VPN","addressList":[{"host":"192.0.2.0/24","protocol":"tcp","port":"443"}]}]}],
		"config":{"nodeGroupConf":{"nodeGroupList":[{"id":"a","addressInfo":[{"type":"other","address":"192.0.2.2:441"}]}]}}
	}}}}`)
	c := &Client{underlayDialer: new(disabledSPAUnderlay)}
	if err := c.parseResource(raw); err != nil {
		t.Fatal(err)
	}
	if c.ipSet.Contains(netaddr.MustParseIP("192.0.2.2")) || !c.ipSet.Contains(netaddr.MustParseIP("192.0.2.3")) {
		t.Fatal("legacy endpoint exclusion changed")
	}
}

func TestSPAL3BackupRetainsNodeIdentity(t *testing.T) {
	c, a, b := routeFixture(t)
	for _, node := range []*routeServer{a, b} {
		udp, err := net.ListenPacket("udp4", node.addr)
		if err != nil {
			t.Fatal(err)
		}
		defer udp.Close()
	}
	spa, err := atrustspa.New("vpn.example:443", "AbC1-xyZ2-XpQr", "device", (&net.Dialer{}).DialContext)
	if err != nil {
		t.Fatal(err)
	}
	c.underlayDialer = &spaTestUnderlay{dial: spa.DialContext}
	r := fixedRoute(c, a, b)
	for i := range r.ranked {
		_, port, _ := net.SplitHostPort(r.ranked[i].target)
		r.ranked[i].address = net.JoinHostPort("example.com", port)
	}
	r.current = r.ranked[0].nodeLine
	a.brokenVIP.Store(true)
	c.setIP(net.ParseIP("192.0.2.8"))
	l, err := NewL3Tunnel(c)
	if err != nil {
		t.Fatal(err)
	}
	c.l3Tunnel = l
	conn, err := l.connectConn("g")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	state := atrustspa.State(conn.tlsConn)
	if conn.line.target != b.addr || state == nil || state.ServerName != "example.com" || len(state.VerifiedChains) == 0 || a.auth.Load() != 1 || b.auth.Load() != 1 {
		t.Fatal("backup lost SPA, verified DNS identity or original port")
	}
}
