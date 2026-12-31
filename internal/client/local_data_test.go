package client

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"uneasyconnect/internal/atrustref/client/atrust/auth"
	"uneasyconnect/internal/testenv"
)

func TestMain(m *testing.M) {
	if os.Getenv("UEC_TEST_CHILD") == "1" {
		os.Exit(m.Run())
	}
	os.Exit(testenv.WithDataDir(m.Run))
}

func testDataPath(t *testing.T, profile string) string {
	t.Helper()
	path, err := localDataPath(profile)
	if err != nil {
		t.Fatal(err)
	}
	return path
}

const (
	demoATrustID = "0123456789abcdef0123456789abcdef"
	demoTopsecID = "abcdef0123456789abcdef0123456789"
)

func TestLocalDataMigration(t *testing.T) {
	const gateway, code, seed = "vpn.example:443", "111111111c", "issued-demo-credential"
	source := writeConfig(t, minimalConfig)
	_, save, err := openSPAStore(source, demoATrustID, gateway, code, false)
	if err != nil {
		t.Fatal(err)
	}
	if err = save(seed); err != nil {
		t.Fatal(err)
	}
	original, err := loadLocalData(source, false)
	if err != nil {
		t.Fatal(err)
	}
	path := writeConfig(t, minimalConfig)
	file := testDataPath(t, path)
	for suffix, b := range map[string][]byte{legacyATrustID: []byte(demoATrustID + "\n"), legacyTopsecID: []byte(demoTopsecID), legacySPA: original.SPA} {
		if err := os.WriteFile(path+suffix, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	st, err := os.Stat(path + legacySPA)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{spaCode: code}
	if id, err := cfg.spaProbeDevice(path); err != nil || id != demoATrustID {
		t.Fatal("probe missed old ID", err)
	}
	if got, _, err := openSPAStore(path, demoATrustID, gateway, code, true); err != nil || got != seed {
		t.Fatal("probe missed old credential", err)
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatal("probe migrated files")
	}
	if err := MigrateLocalData(path); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range legacySuffixes {
		if _, err := os.Stat(path + suffix); !os.IsNotExist(err) {
			t.Fatalf("legacy file remains: %s", suffix)
		}
	}
	var m Manager
	info, err := m.LocalData(path)
	if err != nil || info.ATrustDeviceID != demoATrustID || info.TopsecDeviceID != demoTopsecID || !info.HasSPA || info.SPAUpdated.Unix() != st.ModTime().Unix() {
		t.Fatalf("lost data: %+v %v", info, err)
	}
	if got, save, err := openSPAStore(path, demoATrustID, gateway, code, false); err != nil || got != seed || save != nil {
		t.Fatal("credential not reusable", err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != minimalConfig {
		t.Fatal("migration changed YAML")
	}
	if b, err := os.ReadFile(file); err != nil || bytes.Contains(b, []byte(code)) || bytes.Contains(b, []byte(seed)) || bytes.Contains(b, []byte(path)) {
		t.Fatal("unexpected plaintext", err)
	}
	if st, err := os.Stat(filepath.Dir(file)); err != nil || runtime.GOOS != "windows" && st.Mode().Perm() != 0700 {
		t.Fatal("invalid directory permissions", err)
	}

	// Leftover sidecar after a crash. Existing valid JSON takes priority.
	if err := os.WriteFile(path+legacyATrustID, []byte(demoATrustID), 0600); err != nil {
		t.Fatal(err)
	}
	if err := MigrateLocalData(path); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path + legacyATrustID); !os.IsNotExist(err) {
		t.Fatal("interrupted migration did not finish")
	}
	if err := os.WriteFile(path+legacyATrustID, []byte(demoTopsecID), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := persistentDeviceID("", path, LocalATrustID); err != nil || got != demoATrustID {
		t.Fatal("stale ID overwrote saved data", err)
	}
	if err := m.ClearLocalData(path, LocalATrustID); err != nil {
		t.Fatal(err)
	}
	info, err = m.LocalData(path)
	if err != nil || info.HasSPA || info.ATrustDeviceID != "" || info.TopsecDeviceID != demoTopsecID {
		t.Fatal("incorrect cascading clear", err)
	}
	if err := m.ClearLocalData(path, LocalTopsecID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatal("empty JSON not removed")
	}
	if id, err := persistentDeviceID("", path, LocalATrustID); err != nil || id == demoATrustID || id == demoTopsecID {
		t.Fatal("ID reimported after reset", err)
	}
}

func TestLocalDataFailedMigrationAndRecovery(t *testing.T) {
	var m Manager
	path := writeConfig(t, minimalConfig)
	info, err := m.LocalData(path)
	if err != nil || info.ATrustDeviceID != "" {
		t.Fatal(err)
	}
	if _, err := os.Stat(info.Path); !os.IsNotExist(err) {
		t.Fatal("view created file")
	}
	if err := os.WriteFile(path+legacyATrustID, []byte(demoATrustID), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+legacySPA, []byte("corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := MigrateLocalData(path); err == nil {
		t.Fatal("invalid legacy SPA accepted")
	}
	if _, err := os.Stat(info.Path); !os.IsNotExist(err) {
		t.Fatal("partial migration committed")
	}
	if err := os.Remove(path + legacySPA); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(info.Path, 0700); err != nil {
		t.Fatal(err)
	}
	if err := MigrateLocalData(path); err == nil {
		t.Fatal("migration to directory succeeded")
	}
	if data, err := os.ReadFile(path + legacyATrustID); err != nil || string(data) != demoATrustID {
		t.Fatal("lost original on migration failure")
	}
	if err := os.Remove(info.Path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(info.Path, []byte(`{"version":2}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := MigrateLocalData(path); err == nil {
		t.Fatal("unsupported file overwritten")
	}
	if err := m.ClearLocalData(path, LocalAll); err != nil {
		t.Fatal(err)
	}
	if data, err := m.LocalData(path); err != nil || data.ATrustDeviceID != "" {
		t.Fatal("failed to reset damaged store", err)
	}
}

func TestLocalDataConcurrentUpdates(t *testing.T) {
	path := writeConfig(t, minimalConfig)
	var wg sync.WaitGroup
	type result struct {
		kind LocalDataKind
		id   string
		err  error
	}
	results := make(chan result, 16)
	for i := range cap(results) {
		wg.Go(func() {
			kind := []LocalDataKind{LocalATrustID, LocalTopsecID}[i%2]
			id, err := persistentDeviceID("", path, kind)
			results <- result{kind, id, err}
		})
	}
	wg.Wait()
	close(results)
	d, err := loadLocalData(path, false)
	if err != nil || d.ATrustDeviceID == d.TopsecDeviceID {
		t.Fatal("independent identities lost", err)
	}
	for r := range results {
		if r.err != nil || r.kind == LocalATrustID && r.id != d.ATrustDeviceID || r.kind == LocalTopsecID && r.id != d.TopsecDeviceID {
			t.Fatal("identity mismatch", r.err)
		}
	}
}

func TestLocalDataScopedClearAndStaleWriter(t *testing.T) {
	var m Manager
	path, other := writeConfig(t, minimalConfig), writeConfig(t, minimalConfig)
	open := func(path string) *aTrustCookieStore {
		return openATrustCookieStore(&m, path, "https://vpn.example", demoATrustID, "test-user", "local", "auth/psw").(*aTrustCookieStore)
	}
	cookies := []auth.StoredCookie{
		{Name: "theme", Value: "sensitive", Persistent: true, Expires: time.Now().UTC().Add(time.Hour), Secure: true, HttpOnly: true, Domain: "vpn.example", Path: "/"},
		{Name: "temporary", Value: "sensitive2", Domain: "vpn.example", Path: "/"},
	}
	stale := open(path)
	stale.Save(t.Context(), cookies)
	open(other).Save(t.Context(), cookies)
	_, save, err := openSPAStore(path, demoATrustID, "vpn.example:443", "111111111c", false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = persistentDeviceID("", path, LocalTopsecID); err != nil {
		t.Fatal(err)
	}
	cookies[0].Value = "changed-sensitive"
	stale.Save(t.Context(), cookies)
	if err = save("issued"); err != nil {
		t.Fatal(err)
	}
	info, err := m.LocalData(path)
	if err != nil || len(info.Cookies) != 2 || !info.HasSPA || info.TopsecDeviceID == "" {
		t.Fatalf("failed to merge disjoint writes: %+v %v", info, err)
	}
	if raw, _ := json.Marshal(info); bytes.Contains(raw, []byte("sensitive")) || bytes.Contains(raw, []byte("issued")) {
		t.Fatal("UI exposed credentials")
	}
	if c := info.Cookies[1]; c.Name != "theme" || !c.Secure || !c.HTTPOnly || !c.Persistent {
		t.Fatal("missing metadata")
	}
	if got := open(path).Load(t.Context()); len(got) != 2 || got[1].Value != "changed-sensitive" && got[0].Value != "changed-sensitive" {
		t.Fatal("unrelated write blocked cookies")
	}
	session, err := m.acquire(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = m.ClearLocalData(path, LocalAll); err == nil {
		t.Fatal("cleared active profile")
	}
	session.release()
	if err = m.ClearLocalData(path, LocalSPA); err != nil {
		t.Fatal(err)
	}
	if info, err = m.LocalData(path); err != nil || info.HasSPA || len(info.Cookies) != 2 {
		t.Fatal("SPA reset cleared other fields", err)
	}
	if err = m.ClearLocalData(path, LocalCookies); err != nil {
		t.Fatal(err)
	}
	cookies[0].Value = "post-clear-write"
	if _, _, err = stale.saveDisk(cookies[:1], time.Now()); err == nil {
		t.Fatal("stale writer restored cleared cookies")
	}
	if info, err = m.LocalData(path); err != nil || len(info.Cookies) != 0 || info.TopsecDeviceID == "" {
		t.Fatal("cookie reset failed", err)
	}
	if err = m.ClearLocalData(path, LocalAll); err != nil {
		t.Fatal(err)
	}
	if info, err = m.LocalData(other); err != nil || len(info.Cookies) != 2 {
		t.Fatal("affected other profile", err)
	}
}

func TestLocalDataPathAndFileSafety(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("LOCALAPPDATA", home)
	t.Setenv("XDG_DATA_HOME", "relative")
	path := writeConfig(t, minimalConfig)
	file := testDataPath(t, path)
	base := home
	switch runtime.GOOS {
	case "darwin":
		base = filepath.Join(home, "Library", "Application Support")
	case "windows":
	default:
		base = filepath.Join(home, ".local", "share")
	}
	if filepath.Dir(file) != filepath.Join(base, "UnEasyConnect", "data") || len(filepath.Base(file)) != 64+len(".json") {
		t.Fatalf("unexpected data location %s", file)
	}
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	rel, err := filepath.Rel(cwd, path)
	if err == nil && testDataPath(t, rel) != file {
		t.Fatal("relative path resolved to a different store")
	}
	if runtime.GOOS == "windows" {
		return
	}
	target := filepath.Join(t.TempDir(), "target")
	if err = os.WriteFile(target, []byte(demoATrustID), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(target, path+legacyATrustID); err != nil {
		t.Fatal(err)
	}
	if err = MigrateLocalData(path); err == nil {
		t.Fatal("imported symlink")
	}
	if err = os.Remove(path + legacyATrustID); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(target, file); err != nil {
		t.Fatal(err)
	}
	if _, err = persistentDeviceID("", path, LocalATrustID); err == nil {
		t.Fatal("accepted store symlink")
	}
	if err = os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(filepath.Dir(file), 0755); err != nil {
		t.Fatal(err)
	}
	if _, err = persistentDeviceID("", path, LocalATrustID); err == nil {
		t.Fatal("stored data in non-private directory")
	}
	if got, err := os.ReadFile(target); err != nil || string(got) != demoATrustID {
		t.Fatal("changed symlink target")
	}
}
