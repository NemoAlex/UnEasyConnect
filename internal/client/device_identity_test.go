package client

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestDeviceIdentityPersistsAndRejectsCorruption(t *testing.T) {
	profile := filepath.Join(t.TempDir(), "demo.yaml")
	if err := os.WriteFile(profile, []byte(minimalConfig), 0600); err != nil {
		t.Fatal(err)
	}
	path := testDataPath(t, profile)
	a, err := persistentDeviceID("", profile, LocalATrustID)
	if err != nil {
		t.Fatal(err)
	}
	b, err := persistentDeviceID("", profile, LocalATrustID)
	if err != nil || a != b {
		t.Fatal("identity changed on restart")
	}
	if other, e := persistentDeviceID("", profile, LocalTopsecID); e != nil || other == a {
		t.Fatal("device identities must be separate", e)
	}
	st, err := os.Stat(path)
	if err != nil || runtime.GOOS != "windows" && st.Mode().Perm() != 0600 {
		t.Fatal("identity permissions")
	}
	os.WriteFile(path, []byte("corrupt"), 0600)
	if _, err := persistentDeviceID("", profile, LocalATrustID); err == nil {
		t.Fatal("silently replaced corrupted identity")
	}
	const explicit = "00112233445566778899aabbccddeeff"
	if got, err := persistentDeviceID(explicit, profile, LocalATrustID); err != nil || got != explicit {
		t.Fatal("explicit identity not used")
	}
}
