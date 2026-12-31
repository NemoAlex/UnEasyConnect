package client

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSPAStoreScopeAndReplacement(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vpn.yaml")
	const device, addr, code, issued = "test-device", "vpn.example:443", "111111111c", "issued-test-credential"
	if err := os.WriteFile(path, []byte("untouched"), 0600); err != nil {
		t.Fatal(err)
	}
	seed, save, err := openSPAStore(path, device, addr, code, false)
	if err != nil || seed != "" || save == nil {
		t.Fatal("store not ready", err)
	}
	if err := save(issued); err != nil {
		t.Fatal(err)
	}
	if err := save("stale-credential"); err == nil {
		t.Fatal("stale writer replaced a new credential")
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "untouched" {
		t.Fatal("changed YAML")
	}
	store := testDataPath(t, path)
	data, err := os.ReadFile(store)
	if err != nil || bytes.Contains(data, []byte(issued)) || bytes.Contains(data, []byte(code)) || bytes.Contains(data, []byte(addr)) {
		t.Fatal("unencrypted credential", err)
	}
	if info, err := os.Stat(store); err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		t.Fatal("store permissions", err)
	}
	for _, tc := range []struct{ device, addr, code, want string }{
		{device, addr, code, issued}, {"other", addr, code, ""}, {device, "vpn.example:8443", code, ""}, {device, addr, "222222222d", ""},
	} {
		got, _, err := openSPAStore(path, tc.device, tc.addr, tc.code, false)
		if err != nil || got != tc.want {
			t.Error("credential scope mismatch", err)
		}
	}
	if _, err := updateLocalData(path, func(d *localData) error {
		d.SPA = bytes.Clone(d.SPA)
		d.SPA[len(d.SPA)-1] ^= 1
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := openSPAStore(path, device, addr, code, false); err == nil {
		t.Error("accepted corrupted store")
	}
}

// Exercise two independent CLI sessions against the same local controller.
// Lose the confirmation on purpose: the next process still uses the new ID
// and type and must not request another activation.
func TestSPACLIActivationRestart(t *testing.T) {
	const code, seed = "111111111c", "issued-local-test-seed"
	sum := sha256.Sum256([]byte(code))
	material := []byte(hex.EncodeToString(sum[:]))
	a, _ := aes.NewCipher(material[:32])
	n := aes.BlockSize - len(seed)%aes.BlockSize
	ciphertext := append([]byte(seed), bytes.Repeat([]byte{byte(n)}, n)...)
	cipher.NewCBCEncrypter(a, material[48:]).CryptBlocks(ciphertext, ciphertext)
	var confirmations, reads atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/public/manifest":
			fmt.Fprint(w, `{"code":0,"data":{"server":"aTrust"}}`)
		case "/passport/v1/public/authConfig":
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "demo", Path: "/"})
			fmt.Fprint(w, `{"code":0,"data":{"isLogin":1,"authServerInfoList":[{"authType":"auth/psw","loginDomain":"office"}]}}`)
		case "/passport/v1/user/onlineInfo":
			fmt.Fprint(w, `{"code":0,"data":{"username":"demo"}}`)
		case "/passport/v1/user/logout":
			fmt.Fprint(w, `{"code":0}`)
		case "/controller/v1/user/clientResource":
			body, _ := io.ReadAll(r.Body)
			if bytes.Contains(body, []byte("spaSeed")) != (reads.Add(1) == 1) {
				t.Error("unexpected exchange request")
			}
			fmt.Fprintf(w, `{"code":0,"data":{"appList":{"code":0,"data":{"appInfo":[]}},"spaSeed":{"code":0,"data":{"spaSeed":"%x"}}}}`, ciphertext)
		case "/controller/v1/user/notifyExchangeSPASeedOK":
			confirmations.Add(1)
			panic(http.ErrAbortHandler)
		default:
			t.Error("unexpected request", r.URL.Path)
		}
	}))
	defer srv.Close()
	udp, err := net.ListenPacket("udp4", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	raw := fmt.Sprintf("vpn: {protocol: atrust, server: '%s', username: demo, password: sample, atrust: {spa_enabled: true, spa_code: {env: UEC_TEST_ACTIVATION}}}\nconnection: {tls: {fingerprint: '%x'}}\nnetwork: {mode: web}\n", srv.URL, sha256.Sum256(srv.Certificate().Raw))
	path := writeConfig(t, raw)
	t.Setenv("UEC_TEST_ACTIVATION", code)
	for _, tag := range []string{"11111:1", "11111:0"} {
		var out strings.Builder
		if err := Run(t.Context(), []string{"debug", "apps", "-config", path}, &out); err != nil {
			t.Fatal(err)
		}
		if confirmations.Load() != 1 || strings.Contains(out.String(), seed) || strings.Contains(out.String(), code) {
			t.Fatal("confirmation repeated or unsafe output")
		}
		udp.SetReadDeadline(time.Now().Add(time.Second))
		buf := make([]byte, 2048)
		for {
			n, _, err := udp.ReadFrom(buf)
			if err != nil {
				t.Fatal("missing typed SPA knock", err)
			}
			if bytes.Contains(buf[:n], []byte(tag)) {
				break
			}
		}
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != raw {
		t.Fatal("external source rewritten")
	}
}
