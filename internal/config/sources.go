package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// ValueSource is a reference, never the result of reading it.
type ValueSource struct {
	Env     string   `yaml:"env,omitempty"`
	File    string   `yaml:"file,omitempty"`
	Command []string `yaml:"command,omitempty,flow"`
}

func (v ValueSource) Validate() error {
	n := 0
	if v.Env != "" {
		n++
		if strings.ContainsAny(v.Env, "=\x00\r\n") {
			return errors.New("无效的环境变量名")
		}
	}
	if v.File != "" {
		n++
		if strings.ContainsRune(v.File, 0) {
			return errors.New("无效的文件路径")
		}
	}
	if v.Command != nil {
		n++
		if len(v.Command) == 0 || strings.TrimSpace(v.Command[0]) == "" {
			return errors.New("command 需要非空的程序名和参数数组")
		}
		for _, arg := range v.Command {
			if strings.ContainsRune(arg, 0) {
				return errors.New("无效的命令参数")
			}
		}
	}
	if n != 1 {
		return errors.New("请指定一种非空来源 env、file 或 command")
	}
	return nil
}

type Sources map[string]ValueSource

// Use the Profile schema to distinguish a source from a section or map.
// The final map key may itself contain dots (hostnames and tunnel endpoints).
func sourcePath(key string) ([]string, reflect.Type) {
	t := reflect.TypeOf(Profile{})
	var parts []string
	for key != "" {
		if t.Kind() == reflect.Pointer {
			t = t.Elem()
		}
		part, rest, _ := strings.Cut(key, ".")
		switch t.Kind() {
		case reflect.Struct:
			var next reflect.Type
			for i := 0; i < t.NumField(); i++ {
				f := t.Field(i)
				if strings.Split(f.Tag.Get("yaml"), ",")[0] == part {
					next = f.Type
					break
				}
			}
			if next == nil {
				return nil, nil
			}
			t = next
		case reflect.Map:
			part, rest, t = key, "", t.Elem()
		default:
			return nil, nil
		}
		parts = append(parts, part)
		key = rest
	}
	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t.Kind() == reflect.Struct {
		return nil, nil
	}
	return parts, t
}

func ValidSourceKey(key string) bool {
	parts, t := sourcePath(key)
	return t != nil && strings.Join(parts, ".") == key
}

// Extract only after structural validation. Never interpret data supplied by
// an external source as another source, command or YAML document.
func extractSources(n *yaml.Node, prefix string, refs Sources) error {
	if n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i < len(n.Content); i += 2 {
		k, v := n.Content[i].Value, n.Content[i+1]
		if v.Kind != yaml.MappingNode {
			continue
		}
		key := prefix + k
		_, t := sourcePath(key)
		if t == nil || (t.Kind() == reflect.Map && !mapSource(key, v)) {
			if err := extractSources(v, key+".", refs); err != nil {
				return err
			}
			continue
		}
		var src ValueSource
		if len(v.Content) != 2 || v.Decode(&src) != nil || src.Validate() != nil {
			return fmt.Errorf("%s 的来源无效，请指定 env、file 或 command 数组", key)
		}
		if _, exists := refs[key]; exists {
			return errors.New("重复的字段来源")
		}
		refs[key] = src
		if err := v.Encode(reflect.Zero(t).Interface()); err != nil {
			return err
		}
	}
	return nil
}

// A pre-existing single host named "env" or "file" is still a host.
func mapSource(key string, n *yaml.Node) bool {
	if len(n.Content) != 2 || n.Content[1].Kind == yaml.MappingNode {
		return false
	}
	if key == "network.hosts" {
		if _, err := netip.ParseAddr(n.Content[1].Value); err == nil {
			return false
		}
	}
	return slices.Contains([]string{"env", "command", "file"}, n.Content[0].Value)
}

// Encode from the editable (unresolved) copy. Reinsert omitted optional keys.
func Encode(p Profile, refs Sources) ([]byte, error) {
	if len(refs) == 0 {
		return yaml.Marshal(p)
	}
	var root yaml.Node
	if err := root.Encode(p); err != nil {
		return nil, err
	}
	for _, key := range slices.Sorted(maps.Keys(refs)) {
		src := refs[key]
		if !ValidSourceKey(key) {
			return nil, errors.New("无效的配置字段路径")
		}
		if err := src.Validate(); err != nil {
			return nil, err
		}
		parts, _ := sourcePath(key)
		node := &root
		for i, k := range parts {
			if node.Kind != yaml.MappingNode || (i > 0 && refs[strings.Join(parts[:i], ".")].Present()) {
				return nil, errors.New("字段和子字段不能同时设置来源")
			}
			var child *yaml.Node
			for j := 0; j < len(node.Content); j += 2 {
				if node.Content[j].Value == k {
					child = node.Content[j+1]
					break
				}
			}
			if child == nil {
				child = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
				node.Content = append(node.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: k}, child)
			}
			node = child
		}
		if err := node.Encode(src); err != nil {
			return nil, err
		}
	}
	return yaml.Marshal(&root)
}

func (v ValueSource) Present() bool { return v.Env != "" || v.File != "" || v.Command != nil }

func SetSourceValue(p *Profile, key, value string) error {
	parts, t := sourcePath(key)
	if t == nil {
		return errors.New("invalid source field")
	}
	v := reflect.ValueOf(p).Elem()
	for _, part := range parts {
		if v.Kind() == reflect.Pointer {
			if v.IsNil() {
				v.Set(reflect.New(v.Type().Elem()))
			}
			v = v.Elem()
		}
		if v.Kind() == reflect.Map {
			if v.IsNil() {
				v.Set(reflect.MakeMap(v.Type()))
			}
			v.SetMapIndex(reflect.ValueOf(part), reflect.ValueOf(value))
			return nil
		}
		for i := 0; i < v.NumField(); i++ {
			if strings.Split(v.Type().Field(i).Tag.Get("yaml"), ",")[0] == part {
				v = v.Field(i)
				break
			}
		}
	}
	if v.Kind() == reflect.Pointer {
		if v.IsNil() {
			v.Set(reflect.New(v.Type().Elem()))
		}
		v = v.Elem()
	}
	switch t.Kind() {
	case reflect.String:
		v.SetString(value)
	case reflect.Bool:
		if value != "true" && value != "false" {
			return errors.New("expected boolean")
		}
		v.SetBool(value == "true")
	default:
		var n yaml.Node
		if !json.Valid([]byte(value)) || yaml.Unmarshal([]byte(value), &n) != nil || validateConfigNodeValues(n.Content[0], true) != nil {
			return errors.New("expected JSON collection")
		}
		if t.Kind() == reflect.Map {
			for i := 1; i < len(n.Content[0].Content); i += 2 {
				if n.Content[0].Content[i].Tag != "!!str" {
					return errors.New("expected string values")
				}
			}
		}
		return json.Unmarshal([]byte(value), v.Addr().Interface())
	}
	return nil
}
