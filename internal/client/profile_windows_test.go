package client

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestWindowsProfileReplacement(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "测试_网关.yaml")
	var f ProfileFile
	if err := f.writeProfile(path, []byte("first")); err != nil {
		t.Fatal(err)
	}
	stale := f
	lock, err := lockProfile(path)
	if err != nil {
		t.Fatal(err)
	}
	err = f.writeProfile(path, []byte("blocked"))
	if closeErr := lock.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if err == nil {
		t.Fatal("concurrent write succeeded")
	}
	for _, value := range []string{"second", "third"} {
		if err := f.writeProfile(path, []byte(value)); err != nil {
			t.Fatal(err)
		}
	}
	if err := stale.writeProfile(path, []byte("stale")); err == nil {
		t.Fatal("stale write succeeded")
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "third" {
		t.Fatalf("got %q, %v", data, err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
		t.Fatalf("unexpected files %v, %v", entries, err)
	}
}

func TestWindowsProfileLockPreservesExistingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.yaml")
	existing := path + ".uneasyconnect.lock"
	if err := os.WriteFile(existing, []byte("existing"), 0600); err != nil {
		t.Fatal(err)
	}
	if lock, err := lockProfile(path); err == nil {
		lock.Close()
		t.Fatal("acquired existing file")
	} else if !errors.Is(err, os.ErrExist) {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(existing); err != nil || string(data) != "existing" {
		t.Fatalf("got %q, %v", data, err)
	}
}
