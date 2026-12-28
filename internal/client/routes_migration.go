package client

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

// readProfile is shared by the editor and runtime. Never resolve external
// sources or serialize a normalized profile just to rename a YAML key.
func readProfile(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil || !bytes.Contains(data, []byte("tun_routes")) {
		return data, err
	}
	var doc yaml.Node
	if yaml.Unmarshal(data, &doc) != nil || len(doc.Content) != 1 {
		return data, nil
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return data, nil
	}
	var old *yaml.Node
	current := false
	for i := 0; i < len(root.Content); i += 2 {
		n := root.Content[i+1]
		if root.Content[i].Value != "network" || n.Kind != yaml.MappingNode {
			continue
		}
		for j := 0; j < len(n.Content); j += 2 {
			key := n.Content[j]
			switch key.Value {
			case "routes":
				current = true
			case "tun_routes":
				old = key
			}
		}
	}
	if old == nil {
		return data, nil
	}
	if current {
		return nil, errors.New("network.tun_routes 和 network.routes 同时存在，请合并为 network.routes")
	}
	// YAML columns count Unicode characters. Keep quotes, comments, line
	// endings and all unrelated values byte-for-byte.
	lines := strings.SplitAfter(string(data), "\n")
	if old.Line < 1 || old.Line > len(lines) {
		return data, nil
	}
	line := []rune(lines[old.Line-1])
	col := old.Column - 1
	if col < 0 || col >= len(line) {
		return data, nil
	}
	tail := string(line[col:])
	if !strings.Contains(tail, "tun_routes") {
		return data, nil
	}
	lines[old.Line-1] = string(line[:col]) + strings.Replace(tail, "tun_routes", "routes", 1)
	migrated := []byte(strings.Join(lines, ""))
	if _, _, err := decodeProfile(migrated); err != nil {
		return nil, err
	}
	file := ProfileFile{Path: path, revision: sha256.Sum256(data)}
	if err = file.writeProfile(path, migrated); err != nil {
		// Read-only mounts and symlinks can still use the in-memory profile.
		latest, readErr := os.ReadFile(path)
		if readErr != nil {
			return nil, readErr
		}
		if !bytes.Equal(latest, data) && !bytes.Equal(latest, migrated) {
			return nil, err
		}
	}
	return migrated, nil
}
