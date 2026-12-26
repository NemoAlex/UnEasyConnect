package easyconnect

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type enrollmentDialer struct {
	https, data string
	dataMode    atomic.Bool
}

func (d *enrollmentDialer) DialContext(ctx context.Context, network, _ string) (net.Conn, error) {
	addr := d.https
	if d.dataMode.Load() {
		addr = d.data
	}
	return (&net.Dialer{}).DialContext(ctx, network, addr)
}

// Exercise the real login and tunnel handshake against two loopback listeners.
// The final HTTPS resource response switches subsequent dials to the L3 server.
func TestHIDEnrollmentToTunnel(t *testing.T) {
	t.Run("accepted", func(t *testing.T) { testEnrollmentTunnel(t, false, false) })
	t.Run("expired then accepted", func(t *testing.T) { testEnrollmentTunnel(t, true, false) })
}

// A TCP-only resource list does not imply that the gateway will allocate
// an L3 address. Exercise the case in which the gateway does grant one.
func TestTCPOnlyResourcesWithL3(t *testing.T) {
	testEnrollmentTunnel(t, false, true)
}

func testEnrollmentTunnel(t *testing.T, rejectFirst, tcpOnly bool) {
	p := newTLSTestPKI(t)
	cert := p.leaf(t, "vpn.example", false, false)
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS11,
		MaxVersion:   tls.VersionTLS11,
		CipherSuites: []uint16{tls.TLS_RSA_WITH_RC4_128_SHA},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	const original = "test-session-123"
	session := original
	var want int32 = 1
	if rejectFirst {
		session = "test-session-456"
		want = 2
	}
	d := &enrollmentDialer{data: listener.Addr().String()}
	var passwords, submissions, verifies, opens atomic.Int32
	var enrolledAt atomic.Int64
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/por/login_auth.csp":
			if r.Header.Get("Cookie") != "" {
				t.Error("reused previous session")
			}
			fmt.Fprintf(w, "<Auth><TwfID>initial</TwfID><RSA_ENCRYPT_KEY>%x</RSA_ENCRYPT_KEY></Auth>", p.leafKey.N)
		case "/por/login_psw.csp":
			passwords.Add(1)
			fmt.Fprint(w, "<Auth><NextAuth>4</NextAuth></Auth>")
		case "/por/hardid.csp":
			fmt.Fprint(w, "<Auth><ErrorCode>1</ErrorCode><Result>2</Result></Auth>")
		case "/por/login_hid.csp":
			if verifies.Add(1) == 2 {
				fmt.Fprint(w, "<Auth><ErrorCode>1</ErrorCode><Result>1</Result><TwfID>"+session+"</TwfID></Auth>")
				return
			}
			fmt.Fprint(w, "<Auth><ErrorCode>20046</ErrorCode><Result>0</Result></Auth>")
		case "/por/submithid.csp":
			submissions.Add(1)
			enrolledAt.Store(time.Now().UnixNano())
			fmt.Fprint(w, "<Auth><ErrorCode>1</ErrorCode><Result>9</Result><TwfID>"+original+"</TwfID><pwpErrorCode>0</pwpErrorCode></Auth>")
		case "/por/conf.csp", "/por/rclist.csp":
			if r.URL.Path == "/por/conf.csp" && opens.Add(1) == 1 {
				if time.Since(time.Unix(0, enrolledAt.Load())) < 2*time.Second {
					t.Error("started tunnel too soon")
				}
			}
			if rejectFirst && r.Header.Get("Cookie") == "TWFID="+original {
				fmt.Fprint(w, "<Auth><ErrorCode>20014</ErrorCode></Auth>")
				return
			}
			if r.Header.Get("Cookie") != "TWFID="+session {
				t.Error("wrong resource session")
			}
			if r.URL.Path == "/por/rclist.csp" {
				d.dataMode.Store(true)
			}
			l3 := `<Rc type="2" host="192.0.2.0/24"/>`
			if tcpOnly {
				l3 = ""
			}
			fmt.Fprint(w, `<Resource><Rcs>`+l3+`<Rc type="1" proto="0" host="198.51.100.7:" port="443~443"/></Rcs></Resource>`)
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer s.Close()
	d.https = s.Listener.Addr().String()
	done := make(chan error, 1)
	go func() { done <- serveEnrollmentChannels(listener, session) }()
	id := syntheticHID()
	c, err := New(Options{Server: "https://vpn.example", Dialer: d, Timeout: 3 * time.Second, Insecure: true, HID: &id})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if err := c.Login(ctx, "test", "test"); err != nil {
		t.Fatal(err)
	}
	tun, err := c.OpenEnrolledTunnel(ctx, "test", "test")
	if err != nil {
		select {
		case e := <-done:
			t.Log(e)
		default:
		}
		t.Fatal(err)
	}
	defer tun.Close()
	if tcpOnly {
		res, err := c.Resources()
		if err != nil || len(res.Routes) != 1 || res.Routes[0].String() != "198.51.100.7/32" {
			t.Fatal("unexpected route", res, err)
		}
		if len(tun.ResourceInfo) != 1 || tun.ResourceInfo[0].Type != "TCP" || tun.ResourceInfo[0].Address != "198.51.100.7" || tun.ResourceInfo[0].Reason != "" {
			t.Fatal("missing TCP resource on connected tunnel")
		}
		match := tun.Policy.TCPMatcher()
		if !match("198.51.100.7", 443) || match("198.51.100.7", 80) || match("192.0.2.11", 443) || tun.AllowsPacket(policyPacket("198.51.100.8", 6, 443)) {
			t.Fatal("unexpected TCP resource scope")
		}
	}
	if tun.heartbeatIP.String() != "192.0.2.1" {
		t.Fatal("missing data heartbeat endpoint from IP allocation")
	}
	if !tun.AllowsPacket(policyPacket("198.51.100.7", 6, 443)) ||
		tun.AllowsPacket(policyPacket("198.51.100.7", 6, 80)) ||
		tun.AllowsPacket(policyPacket("198.51.100.7", 17, 443)) {
		t.Fatal("tunnel did not preserve gateway TCP/443 restriction")
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if passwords.Load() != want || opens.Load() != want || submissions.Load() != 1 || verifies.Load() != want || tun.IP.String() != "192.0.2.11" {
		t.Fatalf("passwords=%d verifications=%d submissions=%d opens=%d ip=%v", passwords.Load(), verifies.Load(), submissions.Load(), opens.Load(), tun.IP)
	}
}

func serveEnrollmentChannels(listener net.Listener, session string) error {
	for _, cmd := range []byte{0, 5, 6} {
		conn, err := listener.Accept()
		if err != nil {
			return err
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(6 * time.Second))
		var packet [64]byte
		if _, err = io.ReadFull(conn, packet[:]); err != nil {
			return err
		}
		if packet[0] != cmd || string(packet[36:52]) != session {
			return fmt.Errorf("invalid session or command %d", cmd)
		}
		reply := make([]byte, 36)
		switch cmd {
		case 0:
			copy(reply[4:8], []byte{192, 0, 2, 11})
			copy(reply[12:16], []byte{192, 0, 2, 1})
		case 5:
			reply[0] = 2
		case 6:
			reply[0] = 1
		}
		if _, err = conn.Write(reply); err != nil {
			return err
		}
	}
	return nil
}

func TestEnrollmentRetryLimits(t *testing.T) {
	p := newTLSTestPKI(t)
	for _, tc := range []struct {
		name                     string
		status                   int
		passwordResponse         string
		wantPasswords, wantOpens int32
		wantError                string
	}{
		{"permission denied", 403, "", 0, 1, "403"},
		{"gateway unavailable", 503, "", 0, 1, "503"},
		{"password denied", 401, "<Auth><Result>0</Result></Auth>", 1, 1, "rejected username"},
		{"conflicting password result", 401, "<Auth><ErrorCode>20021</ErrorCode><Result>1</Result><TwfID>test-session-456</TwfID></Auth>", 1, 1, "rejected username"},
		{"second rejection", 401, "<Auth><Result>1</Result><TwfID>test-session-456</TwfID></Auth>", 1, 2, "401"},
		{"MFA", 401, "<Auth><NextAuth>2</NextAuth></Auth>", 1, 1, "额外验证"},
		{"another enrollment", 401, "<Auth><NextAuth>4</NextAuth></Auth>", 1, 1, "登记"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var passwords, opens atomic.Int32
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/por/conf.csp", "/por/rclist.csp":
					if r.URL.Path == "/por/conf.csp" {
						opens.Add(1)
					}
					w.WriteHeader(tc.status)
				case "/por/login_auth.csp":
					fmt.Fprintf(w, "<Auth><TwfID>fresh</TwfID><RSA_ENCRYPT_KEY>%x</RSA_ENCRYPT_KEY></Auth>", p.leafKey.N)
				case "/por/login_psw.csp":
					passwords.Add(1)
					fmt.Fprint(w, tc.passwordResponse)
				case "/por/hardid.csp":
					fmt.Fprint(w, "<Auth><Result>1</Result></Auth>")
				default:
					t.Errorf("unexpected request: %s", r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer s.Close()
			id := syntheticHID()
			c, err := New(Options{Server: s.URL, Dialer: &net.Dialer{}, Timeout: 2 * time.Second, Insecure: true, HID: &id})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.session = "test-session-123"
			c.enrolledAt = time.Now().Add(-time.Minute)
			_, err = c.OpenEnrolledTunnel(t.Context(), "test", "test")
			if err == nil || !strings.Contains(err.Error(), tc.wantError) || passwords.Load() != tc.wantPasswords || opens.Load() != tc.wantOpens || c.HasEnrollmentSession() {
				t.Fatalf("passwords=%d opens=%d err=%v", passwords.Load(), opens.Load(), err)
			}
		})
	}
}

func TestCancelEnrollmentWait(t *testing.T) {
	c := &Client{enrolledAt: time.Now()}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := c.OpenEnrolledTunnel(ctx, "test", "test")
	if !errors.Is(err, context.Canceled) || c.HasEnrollmentSession() {
		t.Fatalf("cancel: %v", err)
	}
}

func TestAmbiguousSessionRepliesDoNotTriggerLogin(t *testing.T) {
	for _, reply := range []string{
		"<Resource><ErrorCode>20014</ErrorCode></Resource>",
		"<Auth><ErrorCode>1</ErrorCode><ErrorCode>20014</ErrorCode></Auth>",
		"<Auth><Message>20014</Message></Auth>",
		"<Auth><ErrorCode>20014</ErrorCode>",
	} {
		if expiredSessionReply([]byte(reply)) {
			t.Errorf("unexpected expiration: %s", reply)
		}
	}
}
