package client

import (
	"os"
	"path/filepath"
	"testing"
)

func TestProfileReplacement(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "测试_VPN 服务器.yaml")
	var f ProfileFile
	if err := f.writeProfile(path, []byte("first")); err != nil {
		t.Fatal(err)
	}
	stale := f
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
