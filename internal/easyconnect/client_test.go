package easyconnect

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"uneasyconnect/internal/socks5"
)

func TestClientDevice(t *testing.T) {
	want := map[string]string{"darwin": "mac", "windows": "win32"}[runtime.GOOS]
	if want == "" {
		want = "linux"
	}
	if got := clientDevice(); got != want {
		t.Fatalf("clientDevice() = %q, want %q", got, want)
	}
}

func TestProbeAndLoginThroughProxy(t *testing.T) {
	// An unusable environment proxy must not override the configured SOCKS5
	// dialer. Use a non-loopback gateway hostname below so HTTP proxy bypass
	// rules for localhost cannot hide a regression.
	for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		t.Setenv(name, "http://127.0.0.1:1")
	}
	for _, name := range []string{"NO_PROXY", "no_proxy"} {
		t.Setenv(name, "")
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var posts atomic.Int32
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/por/login_auth.csp":
			fmt.Fprintf(w, "<Auth><TwfID>initial-session</TwfID><RSA_ENCRYPT_KEY>%x</RSA_ENCRYPT_KEY><RSA_ENCRYPT_EXP>65537</RSA_ENCRYPT_EXP><CSRF_RAND_CODE>nonce</CSRF_RAND_CODE><VPNVERSION>test-version</VPNVERSION><RndImg>0</RndImg></Auth>", key.N)
		case "/por/login_psw.csp":
			posts.Add(1)
			if got := r.URL.Query().Get("dev"); got != clientDevice() {
				t.Errorf("login dev = %q, want %q", got, clientDevice())
			}
			if err := r.ParseForm(); err != nil {
				t.Error(err)
			}
			cookie, err := r.Cookie("TWFID")
			if err != nil || cookie.Value != "initial-session" {
				t.Error("missing session cookie")
			}
			b, err := hex.DecodeString(r.Form.Get("svpn_password"))
			if err != nil {
				t.Error(err)
			}
			plain, err := rsa.DecryptPKCS1v15(rand.Reader, key, b)
			if err != nil || string(plain) != "secret_nonce" {
				t.Error("invalid encrypted password or nonce")
			}
			if r.Form.Get("svpn_name") != "tester" {
				t.Error("invalid username")
			}
			fmt.Fprint(w, "<Auth><Result>1</Result><NextAuth>-1</NextAuth><TwfID>authenticated-session</TwfID></Auth>")
		default:
			http.NotFound(w, r)
		}
	}))
	defer gateway.Close()
	proxyAddress, destinations := fakeProxy(t, gateway.Listener.Addr().String(), "", "")
	d, err := socks5.New("socks5h://"+proxyAddress, time.Second*3)
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(Options{Server: "https://vpn.invalid:10443", Dialer: d, Timeout: time.Second * 3, Insecure: true})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	result, err := c.Probe(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if result.Version != "test-version" || !result.PasswordAuth || posts.Load() != 0 {
		t.Fatalf("bad probe result: %+v", result)
	}
	if err := c.Login(context.Background(), "tester", "secret"); err != nil {
		t.Fatal(err)
	}
	if c.session != "authenticated-session" || posts.Load() != 1 {
		t.Fatal("login did not update session")
	}
	select {
	case destination := <-destinations:
		if destination != "vpn.invalid" {
			t.Fatal(destination)
		}
	case <-time.After(time.Second):
		t.Fatal("request did not traverse SOCKS5")
	}
}

func TestTLSValidationAndProxyAuth(t *testing.T) {
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "<Auth><Result>0</Result></Auth>") }))
	defer gateway.Close()
	proxyAddress, _ := fakeProxy(t, gateway.Listener.Addr().String(), "proxyuser", "proxypass")
	d, err := socks5.New("socks5://proxyuser:proxypass@"+proxyAddress, time.Second*3)
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(Options{Server: gateway.URL, Dialer: d, Timeout: time.Second * 3})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Probe(context.Background()); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("wanted TLS error, got %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(gateway.Certificate())
	trusted, err := New(Options{Server: gateway.URL, Dialer: d, Timeout: time.Second * 3, RootCAs: pool})
	if err != nil {
		t.Fatal(err)
	}
	defer trusted.Close()
	if _, err := trusted.Probe(context.Background()); err == nil || !strings.Contains(err.Error(), "authentication fields") {
		t.Fatalf("wanted valid TLS but invalid VPN response, got %v", err)
	}
}

func TestAuthFailureClearsSession(t *testing.T) {
	for _, reply := range []string{"<Auth><Result>0</Result></Auth>", "<Auth><Result>1</Result><NextAuth>2</NextAuth></Auth>", "<Auth><Result>1</Result><NextService>auth/token</NextService></Auth>"} {
		t.Run(reply, func(t *testing.T) {
			key, _ := rsa.GenerateKey(rand.Reader, 1024)
			gateway := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == "GET" {
					fmt.Fprintf(w, "<Auth><TwfID>session</TwfID><RSA_ENCRYPT_KEY>%x</RSA_ENCRYPT_KEY></Auth>", key.N)
				} else {
					fmt.Fprint(w, reply)
				}
			}))
			defer gateway.Close()
			proxyAddress, _ := fakeProxy(t, gateway.Listener.Addr().String(), "", "")
			d, _ := socks5.New("socks5h://"+proxyAddress, time.Second*3)
			c, _ := New(Options{Server: gateway.URL, Dialer: d, Timeout: time.Second * 3, Insecure: true})
			defer c.Close()
			if err := c.Login(context.Background(), "user", "password"); err == nil || c.session != "" {
				t.Fatal("failed login retained session or reported success")
			}
		})
	}
}

// An independent minimal SOCKS5 server maps an unresolvable VPN hostname to
// the test TLS gateway, proving that the client doesn't resolve or dial it locally.
func fakeProxy(t *testing.T, upstream, user, password string) (string, <-chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	destinations := make(chan string, 16)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(time.Second * 5))
				read := func(n int) []byte {
					b := make([]byte, n)
					if _, err := io.ReadFull(c, b); err != nil {
						return nil
					}
					return b
				}
				hello := read(3)
				if len(hello) != 3 {
					return
				}
				method := byte(0)
				if user != "" {
					method = 2
				}
				c.Write([]byte{5, method})
				if method == 2 {
					header := read(2)
					if len(header) != 2 {
						return
					}
					u := read(int(header[1]))
					length := read(1)
					if len(length) != 1 {
						return
					}
					p := read(int(length[0]))
					if string(u) != user || string(p) != password {
						c.Write([]byte{1, 1})
						return
					}
					c.Write([]byte{1, 0})
				}
				h := read(4)
				if len(h) != 4 {
					return
				}
				var dest string
				switch h[3] {
				case 3:
					n := read(1)
					if len(n) != 1 {
						return
					}
					dest = string(read(int(n[0])))
				case 1:
					dest = net.IP(read(4)).String()
				case 4:
					dest = net.IP(read(16)).String()
				default:
					return
				}
				if len(read(2)) != 2 {
					return
				}
				destinations <- dest
				remote, err := net.DialTimeout("tcp", upstream, time.Second)
				if err != nil {
					return
				}
				defer remote.Close()
				// Fragment the proxy reply to exercise stream parsing.
				for _, b := range []byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0} {
					c.Write([]byte{b})
				}
				done := make(chan struct{})
				go func() { io.Copy(remote, c); remote.(*net.TCPConn).CloseWrite(); close(done) }()
				io.Copy(c, remote)
				c.Close()
				<-done
			}()
		}
	}()
	return ln.Addr().String(), destinations
}
