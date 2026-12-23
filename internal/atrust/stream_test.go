package atrust

import (
	"context"
	"errors"
	"net"
	"testing"

	refclient "uneasyconnect/internal/atrustref/client"
	"uneasyconnect/internal/atrustref/resolve"
	"uneasyconnect/internal/easyconnect"
)

type fakeStream struct {
	domains refclient.DomainResources
	ips     []refclient.IPResource
	dial    func(context.Context, *net.TCPAddr) (net.Conn, error)
}

func (f fakeStream) DomainResources() (refclient.DomainResources, error) {
	if f.domains == nil {
		return nil, errors.New("domain resources not available")
	}
	return f.domains, nil
}
func (f fakeStream) IPResources() ([]refclient.IPResource, error) { return f.ips, nil }
func (f fakeStream) DialTCP(ctx context.Context, addr *net.TCPAddr) (net.Conn, error) {
	return f.dial(ctx, addr)
}

func TestDialStreamUsesDomainTCPTunnel(t *testing.T) {
	old := resolveStreamIPv4
	resolveStreamIPv4 = func(context.Context, string) (net.IP, error) {
		return nil, errors.New("no system address")
	}
	t.Cleanup(func() { resolveStreamIPv4 = old })
	client, server := net.Pipe()
	defer server.Close()
	defer client.Close()
	core := fakeStream{
		domains: refclient.DomainResources{
			"git.example": {{
				PortMin: 80, PortMax: 80, Protocol: "tcp", AppID: "git", NodeGroupID: "g",
				EnableTCPPrefL3: true, AddrPretend: true,
			}},
			".example": {{
				PortMin: 1, PortMax: 65535, Protocol: "tcp", AppID: "wild", AddrPretend: true,
			}},
		},
		dial: func(ctx context.Context, addr *net.TCPAddr) (net.Conn, error) {
			resource, ok := ctx.Value(resolve.ContextKeyDomainResource).(refclient.DomainResource)
			host, _ := ctx.Value(resolve.ContextKeyResolveHost).(string)
			if !ok || resource.AppID != "git" || host != "git.example" || !resolve.IgnoreTCPPrefL3(ctx) {
				t.Fatalf("dial context app=%s host=%s ignore=%v", resource.AppID, host, resolve.IgnoreTCPPrefL3(ctx))
			}
			if !addr.IP.Equal(net.IPv4zero) || addr.Port != 80 {
				t.Fatalf("dial addr %v", addr)
			}
			return client, nil
		},
	}
	conn, err := dialATrustStream(core, context.Background(), "tcp", "Git.Example.:80")
	if err != nil || conn != client {
		t.Fatalf("dial: %v %v", conn, err)
	}
	if _, err := dialATrustStream(core, context.Background(), "tcp", "other.test:80"); !errors.Is(err, easyconnect.ErrStreamUnhandled) {
		t.Fatal(err)
	}
}

func TestDialStreamHostnameUsesResolvedIPResource(t *testing.T) {
	ip := net.IPv4(172, 16, 0, 35)
	old := resolveStreamIPv4
	resolveStreamIPv4 = func(context.Context, string) (net.IP, error) { return ip, nil }
	t.Cleanup(func() { resolveStreamIPv4 = old })
	client, server := net.Pipe()
	defer server.Close()
	defer client.Close()
	core := fakeStream{
		domains: refclient.DomainResources{},
		ips:     nil,
		dial: func(_ context.Context, addr *net.TCPAddr) (net.Conn, error) {
			if !addr.IP.Equal(ip) || addr.Port != 80 {
				t.Fatalf("dial addr %v", addr)
			}
			return client, nil
		},
	}
	conn, err := dialATrustStream(core, context.Background(), "tcp", "git.biomap-int.com:80")
	if err != nil || conn != client {
		t.Fatalf("dial: %v %v", conn, err)
	}
}

func TestDialStreamIPFallsBackOnlyForL3(t *testing.T) {
	ip := net.IPv4(172, 16, 0, 35)
	core := fakeStream{
		domains: refclient.DomainResources{},
		ips: []refclient.IPResource{{
			IPMin: ip, IPMax: ip, PortMin: 80, PortMax: 80, Protocol: "tcp", EnableTCPPrefL3: true,
		}},
		dial: func(context.Context, *net.TCPAddr) (net.Conn, error) {
			return nil, errors.Join(errors.New("host:172.16.0.35 port:443 is not resource"), refclient.ErrResourceNotFound)
		},
	}
	if _, err := dialATrustStream(core, context.Background(), "tcp", "172.16.0.35:80"); !errors.Is(err, easyconnect.ErrStreamUnhandled) {
		t.Fatal(err)
	}
	_, err := dialATrustStream(core, context.Background(), "tcp", "172.16.0.35:443")
	if !errors.Is(err, refclient.ErrResourceNotFound) || errors.Is(err, easyconnect.ErrStreamUnhandled) {
		t.Fatal(err)
	}
}
