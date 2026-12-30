package easyconnect

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAddHardID(t *testing.T) {
	// '0' (0x30) % 16 == 0, '9' (0x39) % 16 == 9, 'A' (0x41) % 16 == 1, 'F' (0x46) % 16 == 6.
	// Using ASCII codes rather than hex values: 'A'+'A' -> (1+1)%16 = 2 ('2'),
	// 'F'+'9' -> (6+9)%16 = 15 ('F'), 'F'+'F' -> (6+6)%16 = 12 ('C').
	a := strings.Repeat("09AF", 8)
	b := strings.Repeat("09AF", 8)
	got, err := AddHardID(a, b)
	if err != nil {
		t.Fatal(err)
	}
	// '0'+'0'->0, '9'+'9'->18%16=2, 'A'+'A'->2, 'F'+'F'->12('C').
	want := strings.Repeat("022C", 8)
	if got != want {
		t.Fatalf("AddHardID=%s, want %s", got, want)
	}
	if _, err := AddHardID("short", b); err == nil {
		t.Fatal("accepted short input")
	}
}

func TestDarwinHIDFormatters(t *testing.T) {
	// Split CFData serial layout: bytes[0..] = tail, bytes[13..] = head.
	split := make([]byte, 32)
	copy(split[0:], "ABCD\x00")
	copy(split[13:], "12345678\x00")
	if got := formatDarwinPlatformSerial(split); got != "12345678ABCD" {
		t.Fatalf("split serial=%q", got)
	}
	// Short Apple Silicon layout (< 13 bytes).
	if got := formatDarwinPlatformSerial([]byte("X9Y8Z7W6V5\x00")); got != "X9Y8Z7W6V5" {
		t.Fatalf("short serial=%q", got)
	}
	if got := formatDarwinPlatformSerial(nil); got != "" {
		t.Fatalf("empty serial=%q", got)
	}

	plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><array><dict>
  <key>other</key><data>AAAA</data>
  <key>serial-number</key>
  <data>
    %s
  </data>
</dict></array></plist>`, base64.StdEncoding.EncodeToString(split))
	if got := parseDarwinPlatformSerialPlist([]byte(plist)); got != "12345678ABCD" {
		t.Fatalf("plist serial=%q", got)
	}

	if got := parseNetworksetupMAC("Ethernet Address: aa:bb:cc:dd:ee:ff (Hardware Port: Wi-Fi)\n"); got != "aa-bb-cc-dd-ee-ff" {
		t.Fatalf("mac=%q", got)
	}
	if got := parseNetworksetupMAC("en0 is not a valid hardware port name\n"); got != "" {
		t.Fatalf("unexpected mac from error output: %q", got)
	}
	if got := parseNetworksetupMAC("Ethernet Address: (null) (Hardware Port: Wi-Fi)\n"); got != "" {
		t.Fatalf("unexpected mac from null output: %q", got)
	}
	if got := lastLinePreserveNewline("first\nsecond\n"); got != "second\n" {
		t.Fatalf("lastLine=%q", got)
	}

	hostB64 := base64.StdEncoding.EncodeToString([]byte("TestMac\n"))
	id, err := buildUnixDeviceIdentity("SER123", "aa-bb-cc-dd-ee-ff", hostB64)
	if err != nil {
		t.Fatal(err)
	}
	combined, _ := AddHardID(md5UpperHex([]byte("SER123")), md5UpperHex([]byte("aa-bb-cc-dd-ee-ff")))
	wantHID := md5UpperHex([]byte(combined))
	wantAll := wantHID + md5UpperHex([]byte("aa-bb-cc-dd-ee-ff")) + md5UpperHex([]byte(hostB64))
	if id.HID != wantHID || id.AllHID != wantAll || len(id.AllHID) != 96 || id.MAC != "aa-bb-cc-dd-ee-ff" || id.HostName != hostB64 {
		t.Fatalf("unexpected unix identity: %+v", id)
	}

	// Disk-only fallback sets default MAC.
	diskOnly, err := buildUnixDeviceIdentity("SER123", "", hostB64)
	if err != nil {
		t.Fatal(err)
	}
	if diskOnly.MAC != defaultHIDMAC || diskOnly.HID != md5UpperHex([]byte(md5UpperHex([]byte("SER123")))) {
		t.Fatalf("unexpected disk-only identity: %+v", diskOnly)
	}
	// Neither disk nor MAC fails.
	if _, err := buildUnixDeviceIdentity("", "", hostB64); err == nil {
		t.Fatal("expected error when both disk and MAC missing")
	}
}

func TestLinuxAndWindowsDiskConversionVectors(t *testing.T) {
	// Cross-checked vectors from docs/EASYCONNECT_HID.md.
	vectors := []struct {
		name      string
		raw       []byte
		wantLinux string
		wantWin   string
	}{
		{"abcd", []byte("abcd"), "badc\n", "badc"},
		{"leading spaces", []byte("  ab"), "ba\n", "  ba"},
		{"trailing spaces", []byte("ab  "), "ba  \n", "ba"},
		{"embedded nul", []byte{'a', 0, 'b', 'c'}, "acb\n", ""},
		{"all spaces", []byte("    "), "\n", " "},
	}
	for _, tc := range vectors {
		t.Run(tc.name, func(t *testing.T) {
			if got := parseLinuxSGIOWords(tc.raw); got != tc.wantLinux {
				t.Errorf("linux SG_IO=%q, want %q", got, tc.wantLinux)
			}
			words := make([]uint16, len(tc.raw)/2)
			for i := range words {
				words[i] = binary.LittleEndian.Uint16(tc.raw[i*2 : i*2+2])
			}
			if got := winConvertToString(words); got != tc.wantWin {
				t.Errorf("windows ConvertToString=%q, want %q", got, tc.wantWin)
			}
		})
	}

	identify := make([]byte, 512)
	copy(identify[20:40], "DISK-SERIAL-RAW\x00XXXX")
	if got := parseLinuxHDIOSerial(identify); got != "DISK-SERIAL-RAW" {
		t.Fatalf("hdio serial=%q", got)
	}

	procNetDev := "Inter-|   Receive | Transmit\n face |bytes packets\n    lo: 1 2\n  eth0: 3 4\n ens33: 5 6\n"
	gotIfaces := parseProcNetDev(procNetDev)
	wantIfaces := []string{"Inter-", "face", "lo", "eth0", "ens33"}
	if strings.Join(gotIfaces, ",") != strings.Join(wantIfaces, ",") {
		t.Fatalf("ifaces=%v, want %v", gotIfaces, wantIfaces)
	}
}

func TestWindowsHIDHelpers(t *testing.T) {
	// "32313433" -> group "3231" -> 0x34('4'), 0x33('3'), wait: off 2 then 0:
	// bytes 0..3 = "3231" -> hex(31)='1', hex(32)='2'; bytes 4..7 = "3433" -> hex(33)='3', hex(34)='4'.
	if got := winFlipAndCodeBytes("32313433"); got != "1234" {
		t.Fatalf("flipAndCodeBytes=%q", got)
	}
	if !winIsValidDiskSerial("A123") || !winIsValidDiskSerial(strings.Repeat(" ", 19)+"Z") || winIsValidDiskSerial("   ") {
		t.Fatal("winIsValidDiskSerial failed")
	}
	// 0xAABBCCDD: b0=0xDD, b1=0xCC, b2=0xBB, b3=0xAA -> "%02x%02X%02x%02x"(b2,b0,b1,b3) = "bbDDccaa".
	if got := winFormatVolumeSerial(0xAABBCCDD); got != "bbDDccaa" {
		t.Fatalf("volumeSerial=%q, want bbDDccaa", got)
	}

	physMAC := []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	bestMAC := []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}
	id, err := winBuildDeviceIdentity("DISK-V2", "DISK-V1", physMAC, bestMAC, "bbDDccaa", "bbDDccaa", "WINHOST")
	if err != nil {
		t.Fatal(err)
	}
	wantAll := md5UpperHex([]byte("DISK-V2")) +
		md5UpperHex([]byte("DISK-V1")) +
		md5UpperHex(physMAC) +
		md5UpperHex(bestMAC) +
		md5UpperHex([]byte("bbDDccaa"))
	if id.HID != md5UpperHex([]byte("DISK-V2")) || id.AllHID != wantAll || len(id.AllHID) != 160 || id.MAC != "00-11-22-33-44-55" || id.HostName != base64.StdEncoding.EncodeToString([]byte("WINHOST")) {
		t.Fatalf("unexpected windows identity: %+v", id)
	}

	// No disk, no physMAC, no cVolSerial: falls back to bestMAC for HID/MAC and hostname for slot 5.
	fallback, err := winBuildDeviceIdentity("", "", nil, bestMAC, "", "", "WINHOST")
	if err != nil {
		t.Fatal(err)
	}
	wantFallbackAll := md5UpperHex(bestMAC) + md5UpperHex([]byte("WINHOST"))
	if fallback.HID != md5UpperHex(bestMAC) || fallback.AllHID != wantFallbackAll || fallback.MAC != "aa-bb-cc-dd-ee-ff" {
		t.Fatalf("unexpected fallback windows identity: %+v", fallback)
	}
}

func TestParseManualHID(t *testing.T) {
	if id, err := ParseManualHID("", "", ""); err != nil || id != nil {
		t.Fatalf("empty manual HID: %v %v", id, err)
	}
	seg := strings.Repeat("a1", 16)
	id, err := ParseManualHID(seg+seg, "AA:BB:CC:DD:EE:FF", "my-host")
	if err != nil {
		t.Fatal(err)
	}
	if id.HID != strings.ToUpper(seg) || id.AllHID != strings.ToUpper(seg+seg) || id.MAC != "aa-bb-cc-dd-ee-ff" || id.HostName != base64.StdEncoding.EncodeToString([]byte("my-host")) {
		t.Fatalf("unexpected parsed HID: %+v", id)
	}
	for _, bad := range [][3]string{
		{"", "aa-bb-cc-dd-ee-ff", ""},
		{"", "", "host"},
		{"deadbeef", "", ""},
		{strings.Repeat("zz", 16), "", ""},
		{strings.Repeat("aa", 16*6), "", ""},
		{seg, "invalid-mac", ""},
		{seg, "", "bad\x00host"},
	} {
		if _, err := ParseManualHID(bad[0], bad[1], bad[2]); err == nil {
			t.Fatalf("accepted invalid manual HID: %v", bad)
		}
	}
}

func syntheticHID() DeviceIdentity {
	s1 := strings.Repeat("A", 32)
	s2 := strings.Repeat("B", 32)
	s3 := strings.Repeat("C", 32)
	return DeviceIdentity{
		HID:      s1,
		AllHID:   s1 + s2 + s3,
		MAC:      "12-34-56-78-9a-bc",
		HostName: base64.StdEncoding.EncodeToString([]byte("synthetic-host")),
	}
}

func TestLoginHIDSuccessAndPasswordChange(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	wantID := syntheticHID()

	for _, tc := range []struct {
		name           string
		nextFields     string
		loginHIDReply  string
		wantPwdCode    int
		wantSession    string
		wantPwdSession string
	}{
		{
			name:          "normal success via NextAuth=4",
			nextFields:    "<Result>2</Result><NextAuth>4</NextAuth><NextService>auth/hid</NextService>",
			loginHIDReply: "<Auth><ErrorCode>1</ErrorCode><Result>1</Result><TwfID>hid-authed</TwfID></Auth>",
			wantSession:   "hid-authed",
		},
		{
			name:           "forced password change after HID (pwpErrorCode=2)",
			nextFields:     "<Result>2</Result><NextAuth>4</NextAuth><NextService>auth/hid</NextService>",
			loginHIDReply:  "<Auth><ErrorCode>1</ErrorCode><Result>0</Result><TwfID>pwd-session</TwfID><pwpErrorCode>2</pwpErrorCode><CurAuth>4</CurAuth></Auth>",
			wantPwdCode:    2,
			wantPwdSession: "pwd-session",
		},
		{
			name:          "password expiry reminder (pwpErrorCode=4) continues login",
			nextFields:    "<NextService>auth/hid</NextService>",
			loginHIDReply: "<Auth><ErrorCode>1</ErrorCode><Result>0</Result><TwfID>hid-warn-ok</TwfID><pwpErrorCode>4</pwpErrorCode></Auth>",
			wantSession:   "hid-warn-ok",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var sawHardID, sawLoginHID bool
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/por/login_auth.csp":
					fmt.Fprintf(w, "<Auth><TwfID>initial</TwfID><RSA_ENCRYPT_KEY>%x</RSA_ENCRYPT_KEY></Auth>", key.N)
				case "/por/login_psw.csp":
					fmt.Fprintf(w, "<Auth><TwfID>after-psw</TwfID>%s</Auth>", tc.nextFields)
				case "/por/hardid.csp":
					sawHardID = true
					if r.Method != "GET" || r.Header.Get("Cookie") != "TWFID=after-psw" || r.URL.Query().Get("manual_submit") != "1" || r.URL.Query().Get("apiversion") != "1" {
						t.Errorf("bad hardid.csp request: %s %s cookie=%s", r.Method, r.URL.RawQuery, r.Header.Get("Cookie"))
					}
					fmt.Fprint(w, "<Auth><ErrorCode>1</ErrorCode><Result>2</Result></Auth>")
				case "/por/login_hid.csp":
					sawLoginHID = true
					r.ParseForm()
					if r.Method != "POST" || r.Header.Get("Cookie") != "TWFID=after-psw" ||
						r.Form.Get("hid") != wantID.AllHID ||
						r.Form.Get("hostname") != wantID.HostName ||
						r.Form.Get("macaddress") != wantID.MAC ||
						r.Form.Get("ignore") != "0" {
						t.Errorf("bad login_hid.csp form: %v", r.Form)
					}
					fmt.Fprint(w, tc.loginHIDReply)
				case "/por/perinfo.csp":
					if r.Header.Get("Cookie") != "TWFID="+tc.wantPwdSession {
						t.Errorf("wrong password policy session cookie: %s", r.Header.Get("Cookie"))
					}
					fmt.Fprint(w, "<Auth><ErrorCode>1</ErrorCode><FLAG_CHG_PSW>0</FLAG_CHG_PSW></Auth>")
				default:
					t.Errorf("unexpected path: %s", r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer s.Close()

			c, err := New(Options{Server: s.URL, Dialer: &net.Dialer{}, Timeout: time.Second, Insecure: true})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.collectHID = func() (DeviceIdentity, error) { return wantID, nil }

			err = c.Login(context.Background(), "user", "pass")
			if !sawHardID || !sawLoginHID {
				t.Fatalf("missing HID requests: hardid=%v login_hid=%v", sawHardID, sawLoginHID)
			}
			if tc.wantPwdCode > 0 {
				var req *PasswordChangeRequired
				if !errors.As(err, &req) || req.Code != tc.wantPwdCode {
					t.Fatalf("expected PasswordChangeRequired(%d), got %v", tc.wantPwdCode, err)
				}
				if c.session != "" || c.passwordSession != tc.wantPwdSession {
					t.Fatalf("unexpected session state: session=%q pwdSession=%q", c.session, c.passwordSession)
				}
				if _, pErr := c.PasswordPolicy(context.Background()); pErr == nil || !strings.Contains(pErr.Error(), "did not permit") {
					t.Fatalf("expected disallowed password change policy error, got %v", pErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("login failed: %v", err)
			}
			if c.session != tc.wantSession {
				t.Fatalf("session=%q, want %q", c.session, tc.wantSession)
			}
		})
	}
}

func TestLoginHIDChainedWithTOTP(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 1024)
	wantID := syntheticHID()
	var steps []string
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		steps = append(steps, r.URL.Path)
		switch r.URL.Path {
		case "/por/login_auth.csp":
			fmt.Fprintf(w, "<Auth><TwfID>s0</TwfID><RSA_ENCRYPT_KEY>%x</RSA_ENCRYPT_KEY></Auth>", key.N)
		case "/por/login_psw.csp":
			fmt.Fprint(w, "<Auth><TwfID>s1</TwfID><NextAuth>4</NextAuth></Auth>")
		case "/por/hardid.csp":
			fmt.Fprint(w, "<Auth><ErrorCode>1</ErrorCode><Result>2</Result></Auth>")
		case "/por/login_hid.csp":
			fmt.Fprint(w, "<Auth><ErrorCode>1</ErrorCode><Result>2</Result><TwfID>s2</TwfID><NextAuth>7</NextAuth></Auth>")
		case "/por/login_token.csp":
			fmt.Fprint(w, "<Auth><Message>Totp auth succ</Message><TwfID>s3</TwfID></Auth>")
		default:
			http.NotFound(w, r)
		}
	}))
	defer s.Close()
	c, err := New(Options{
		Server: s.URL, Dialer: &net.Dialer{}, Timeout: time.Second, Insecure: true,
		HID: &wantID,
		ChallengeHandler: func(_ context.Context, ch Challenge) (string, error) {
			if ch.Kind != "totp" {
				t.Fatalf("unexpected challenge: %s", ch.Kind)
			}
			return "654321", nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Login(context.Background(), "user", "pass"); err != nil {
		t.Fatal(err)
	}
	if c.session != "s3" || len(steps) != 5 {
		t.Fatalf("session=%q steps=%v", c.session, steps)
	}
}

func TestLoginHIDRegistrationAndRejection(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 1024)
	wantID := syntheticHID()

	for _, tc := range []struct {
		name              string
		nonInteractive    bool
		hardIDResult      string
		hardIDReply       string
		wantSubmitSession string
		loginHIDReply     string
		submitReply       string
		wantSession       string
		wantSubmit        bool
		wantErr           string
	}{
		{
			name:          "registration returns an authenticated session",
			hardIDResult:  "2",
			loginHIDReply: "<Auth><ErrorCode>20046</ErrorCode><Result>0</Result></Auth>",
			submitReply:   "<Auth><ErrorCode>1</ErrorCode><Result>9</Result><pwpErrorCode>0</pwpErrorCode><TwfID>test-session-123</TwfID></Auth>",
			wantSubmit:    true,
			wantSession:   "test-session-123",
		},
		{
			name:         "registration with incomplete L3 session",
			hardIDResult: "1",
			submitReply:  "<Auth><ErrorCode>1</ErrorCode><Result>9</Result><TwfID>short</TwfID></Auth>",
			wantSubmit:   true,
			wantErr:      "未通过",
		},
		{
			name:         "registration with password action",
			hardIDResult: "1",
			submitReply:  "<Auth><ErrorCode>1</ErrorCode><Result>9</Result><TwfID>test-session-123</TwfID><pwpErrorCode>2</pwpErrorCode></Auth>",
			wantSubmit:   true,
			wantErr:      "未通过",
		},
		{
			name:         "repeated enrollment request",
			hardIDResult: "1",
			submitReply:  "<Auth><ErrorCode>1</ErrorCode><Result>2</Result><NextAuth>4</NextAuth></Auth>",
			wantSubmit:   true,
			wantErr:      "仍要求",
		},
		{
			name:          "pending approval overrides registration hint",
			hardIDResult:  "2",
			loginHIDReply: "<Auth><ErrorCode>20202</ErrorCode><NextService>hid/hard_signature</NextService></Auth>",
			wantErr:       "等待审批",
		},
		{
			name:         "result 9 missing session",
			hardIDResult: "1",
			submitReply:  "<Auth><ErrorCode>1</ErrorCode><Result>9</Result></Auth>",
			wantSubmit:   true,
			wantErr:      "未通过",
		},
		{
			name:         "result 9 with pending MFA",
			hardIDResult: "1",
			submitReply:  "<Auth><ErrorCode>1</ErrorCode><Result>9</Result><TwfID>test-session-123</TwfID><NextAuth>2</NextAuth></Auth>",
			wantSubmit:   true,
			wantErr:      "未通过",
		},
		{
			name:         "device limit",
			hardIDResult: "1",
			submitReply:  "<Auth><ErrorCode>20205</ErrorCode><Result>9</Result><TwfID>test-session-123</TwfID></Auth>",
			wantSubmit:   true,
			wantErr:      "数量已达上限",
		},
		{
			name:          "result 9 on verification alone is not enrollment",
			hardIDResult:  "2",
			loginHIDReply: "<Auth><ErrorCode>1</ErrorCode><Result>9</Result><TwfID>test-session-123</TwfID></Auth>",
			wantErr:       "未通过",
		},
		{
			name:         "registration result 9 with invalid session",
			hardIDResult: "1",
			submitReply:  "<Auth><ErrorCode>1</ErrorCode><Result>9</Result><TwfID>bad session</TwfID></Auth>",
			wantSubmit:   true,
			wantErr:      "invalid authentication session",
		},
		{
			name:         "registration status",
			hardIDResult: "1",
			submitReply:  "<Auth><ErrorCode>1</ErrorCode><Result>2</Result><NextAuth>-1</NextAuth></Auth>",
			wantSubmit:   true,
			wantErr:      "设备登记：ErrorCode=1, Result=2, NextAuth=-1",
		},
		{
			name:          "malformed verification",
			hardIDResult:  "2",
			loginHIDReply: "<secret-hid-msg>",
			wantErr:       "设备验证：无法解析 VPN 服务器响应",
		},
		{
			name:          "redacted verification",
			hardIDResult:  "2",
			loginHIDReply: "<Auth><ErrorCode>secret-hid-msg</ErrorCode><Result>123456789</Result></Auth>",
			wantErr:       "设备验证：ErrorCode=异常, Result=异常, NextAuth=缺失",
		},
		{
			name:          "missing result and next step",
			hardIDResult:  "2",
			loginHIDReply: "<Auth><ErrorCode>1</ErrorCode></Auth>",
			wantErr:       "未通过",
		},
		{
			name:          "failed result without password action",
			hardIDResult:  "2",
			loginHIDReply: "<Auth><ErrorCode>1</ErrorCode><Result>0</Result></Auth>",
			wantErr:       "未通过",
		},
		{
			name:          "incomplete next step",
			hardIDResult:  "2",
			loginHIDReply: "<Auth><ErrorCode>1</ErrorCode><Result>2</Result><NextAuth>-1</NextAuth></Auth>",
			wantErr:       "未通过",
		},
		{
			name:        "configuration requires admin without error code",
			hardIDReply: "<Auth><NextService>hid/contact_admin</NextService></Auth>",
			wantErr:     "联系管理员",
		},
		{
			name:        "configuration failure overrides automatic registration",
			hardIDReply: "<Auth><ErrorCode>1</ErrorCode><Result>1</Result><NextService>hid/code_failed</NextService></Auth>",
			wantErr:     "验证失败",
		},
		{
			name:        "invalid configuration session stops before verification",
			hardIDReply: "<Auth><Result>2</Result><TwfID>bad session</TwfID></Auth>",
			wantErr:     "invalid authentication session",
		},
		{
			name:          "invalid verification session stops before registration",
			hardIDResult:  "2",
			loginHIDReply: "<Auth><ErrorCode>20046</ErrorCode><TwfID>bad session</TwfID></Auth>",
			wantErr:       "invalid authentication session",
		},
		{
			name:           "unbound non-interactive stops without submit",
			nonInteractive: true,
			hardIDResult:   "2",
			loginHIDReply:  "<Auth><ErrorCode>20046</ErrorCode><Message>secret-hid-msg</Message></Auth>",
			wantSubmit:     false,
			wantErr:        "验证失败",
		},
		{
			name:          "registration service submits without confirmation",
			hardIDResult:  "2",
			loginHIDReply: "<Auth><NextService>hid/hard_signature</NextService></Auth>",
			submitReply:   "<Auth><ErrorCode>20200</ErrorCode></Auth>",
			wantSubmit:    true,
			wantErr:       "等待管理员审批",
		},
		{
			name:              "unbound device submits single HID pending approval",
			hardIDResult:      "2",
			loginHIDReply:     "<Auth><ErrorCode>20046</ErrorCode><TwfID>s3</TwfID></Auth>",
			wantSubmitSession: "s3",
			submitReply:       "<Auth><ErrorCode>20200</ErrorCode><Message>secret-hid-msg</Message></Auth>",
			wantSubmit:        true,
			wantErr:           "等待管理员审批",
		},
		{
			name:          "unbound device auto-registered",
			hardIDResult:  "2",
			loginHIDReply: "<Auth><ErrorCode>20046</ErrorCode></Auth>",
			submitReply:   "<Auth><ErrorCode>20209</ErrorCode></Auth>",
			wantSubmit:    true,
			wantErr:       "重新登录",
		},
		{
			name:         "hardid Result=1 auto-collect succeeds",
			hardIDResult: "1",
			submitReply:  "<Auth><ErrorCode>1</ErrorCode><Result>1</Result><TwfID>auto-ok</TwfID></Auth>",
			wantSubmit:   true,
			wantSession:  "auto-ok",
		},
		{
			name:           "hardid Result=1 blocked in non-interactive mode",
			nonInteractive: true,
			hardIDResult:   "1",
			wantSubmit:     false,
			wantErr:        "登记",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var submitted, passwordSent bool
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/por/login_auth.csp":
					fmt.Fprintf(w, "<Auth><TwfID>s0</TwfID><RSA_ENCRYPT_KEY>%x</RSA_ENCRYPT_KEY></Auth>", key.N)
				case "/por/login_psw.csp":
					if passwordSent {
						t.Error("duplicate login")
					}
					passwordSent = true
					fmt.Fprint(w, "<Auth><TwfID>s1</TwfID><NextAuth>4</NextAuth></Auth>")
				case "/por/hardid.csp":
					if tc.hardIDReply != "" {
						fmt.Fprint(w, tc.hardIDReply)
						return
					}
					fmt.Fprintf(w, "<Auth><ErrorCode>1</ErrorCode><Result>%s</Result><TwfID>s2</TwfID></Auth>", tc.hardIDResult)
				case "/por/login_hid.csp":
					if submitted {
						t.Error("duplicate verification")
					}
					if tc.loginHIDReply == "" {
						t.Error("unexpected HID verification")
					}
					if r.Header.Get("Cookie") != "TWFID=s2" {
						t.Error("verification did not use configuration session")
					}
					fmt.Fprint(w, tc.loginHIDReply)
				case "/por/submithid.csp":
					if submitted {
						t.Error("duplicate submission")
					}
					submitted = true
					want := tc.wantSubmitSession
					if want == "" {
						want = "s2"
					}
					if r.Header.Get("Cookie") != "TWFID="+want {
						t.Error("registration did not use latest session")
					}
					r.ParseForm()
					if r.Form.Get("hid") != wantID.HID || r.Form.Get("hostname") != wantID.HostName || r.Form.Get("macaddress") != wantID.MAC {
						t.Errorf("submithid must send single 32-char HID, got %v", r.Form)
					}
					fmt.Fprint(w, tc.submitReply)
				default:
					http.NotFound(w, r)
				}
			}))
			defer s.Close()

			c, err := New(Options{
				Server: s.URL, Dialer: &net.Dialer{}, Timeout: time.Second, Insecure: true,
				NonInteractive: tc.nonInteractive,
				HID:            &wantID,
				ChallengeHandler: func(_ context.Context, ch Challenge) (string, error) {
					t.Errorf("unexpected prompt during HID registration: %s", ch.Kind)
					return "", context.Canceled
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()

			err = c.Login(context.Background(), "user", "pass")
			if submitted != tc.wantSubmit {
				t.Fatalf("submitted=%v, want %v (err=%v)", submitted, tc.wantSubmit, err)
			}
			if tc.wantSession != "" {
				if err != nil || c.session != tc.wantSession {
					t.Fatalf("expected auto-collect success, got err=%v session=%q", err, c.session)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
			for _, secret := range []string{"secret-hid-msg", wantID.HID, wantID.AllHID, wantID.MAC, wantID.HostName} {
				if strings.Contains(err.Error(), secret) {
					t.Fatalf("error leaked sensitive value %q: %v", secret, err)
				}
			}
			if c.session != "" {
				t.Fatal("retained session after HID failure")
			}
		})
	}
}

func TestLoginHIDCollectorFailureIsRedacted(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 1024)
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/por/login_auth.csp":
			fmt.Fprintf(w, "<Auth><TwfID>s0</TwfID><RSA_ENCRYPT_KEY>%x</RSA_ENCRYPT_KEY></Auth>", key.N)
		case "/por/login_psw.csp":
			fmt.Fprint(w, "<Auth><TwfID>s1</TwfID><NextAuth>4</NextAuth></Auth>")
		default:
			t.Errorf("should not contact gateway when collector fails: %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer s.Close()
	c, err := New(Options{Server: s.URL, Dialer: &net.Dialer{}, Timeout: time.Second, Insecure: true})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.collectHID = func() (DeviceIdentity, error) { return DeviceIdentity{}, errors.New("sensitive-serial-123") }
	err = c.Login(context.Background(), "user", "pass")
	if err == nil || !strings.Contains(err.Error(), "硬件特征码") || strings.Contains(err.Error(), "sensitive-serial-123") {
		t.Fatalf("unexpected collector error: %v", err)
	}
	if c.session != "" {
		t.Fatal("retained session after collector failure")
	}
}
