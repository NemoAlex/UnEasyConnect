package config

import (
	"bytes"
	"errors"
	"io"

	"gopkg.in/yaml.v3"
)

// Decode validates a single profile without reading any external values.
func Decode(b []byte) (Profile, Sources, error) {
	var raw Profile
	refs := Sources{}
	var doc yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader(b))
	if dec.Decode(&doc) != nil || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return raw, nil, errors.New("configuration must be a YAML mapping")
	}
	var extra yaml.Node
	if dec.Decode(&extra) != io.EOF {
		return raw, nil, errors.New("configuration must contain exactly one document")
	}
	// Keep numeric SSH ports convenient without allowing numeric credentials
	// or loosening the schema for other fields.
	if options := mappingValue(mappingValue(doc.Content[0], "connection"), "ssh"); options != nil {
		if mappingValue(options, "executable") != nil {
			return raw, nil, errors.New("内置 SSH 不支持 connection.ssh.executable，请删除该字段")
		}
		if port := mappingValue(options, "port"); port != nil && port.Tag == "!!int" {
			port.Tag = "!!str"
		}
	}
	if err := validateConfigNode(doc.Content[0]); err != nil {
		return raw, nil, err
	}
	if err := extractSources(doc.Content[0], "", refs); err != nil {
		return raw, nil, err
	}
	if len(refs) > 0 {
		var err error
		b, err = yaml.Marshal(&doc)
		if err != nil {
			return raw, nil, err
		}
	}
	dec = yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if dec.Decode(&raw) != nil {
		return raw, nil, errors.New("configuration contains unknown fields or invalid field types; use the nested YAML examples in configs/")
	}

	has := func(k, v string) bool { return v != "" || refs[k].Present() }
	code := has("vpn.totp_code", raw.VPN.TOTPCode)
	secret := has("vpn.totp_secret", raw.VPN.TOTPSecret)
	legacy := raw.VPN.EasyConnect != nil && has("vpn.easyconnect.totp_secret", raw.VPN.EasyConnect.TOTPSecret)
	if code && (secret || legacy) || secret && legacy && (refs["vpn.totp_secret"].Present() || refs["vpn.easyconnect.totp_secret"].Present()) {
		return raw, nil, errors.New("TOTP 密钥与动态验证码只能配置一个来源")
	}
	return raw, refs, nil
}

func mappingValue(node *yaml.Node, name string) *yaml.Node {
	if node != nil && node.Kind == yaml.MappingNode {
		for i := 0; i < len(node.Content); i += 2 {
			if node.Content[i].Value == name {
				return node.Content[i+1]
			}
		}
	}
	return nil
}

func validateConfigNode(n *yaml.Node) error {
	return validateConfigNodeValues(n, false)
}

func validateConfigNodeValues(n *yaml.Node, hostValues bool) error {
	switch n.Kind {
	case yaml.MappingNode:
		seen := map[string]bool{}
		for i := 0; i < len(n.Content); i += 2 {
			k := n.Content[i]
			if k.Kind != yaml.ScalarNode || k.Tag != "!!str" || seen[k.Value] {
				return errors.New("configuration has duplicate or invalid keys")
			}
			seen[k.Value] = true
			v := n.Content[i+1]
			if v.Kind == yaml.ScalarNode {
				want := "!!str"
				if !hostValues && (k.Value == "verify" || k.Value == "use_proxy" || k.Value == "reconnect" || k.Value == "spa_enabled") {
					want = "!!bool"
				}
				if v.Tag != want {
					return errors.New("configuration scalar has an invalid type")
				}
			}

			if err := validateConfigNodeValues(n.Content[i+1], k.Value == "hosts"); err != nil {
				return err
			}
		}
	case yaml.SequenceNode:
		for _, v := range n.Content {
			if v.Kind != yaml.ScalarNode || v.Tag != "!!str" {
				return errors.New("configuration lists must contain strings")
			}
		}
	case yaml.ScalarNode:
		if n.Tag != "!!str" && n.Tag != "!!bool" {
			return errors.New("configuration values must have explicit string or boolean types; null is not allowed")
		}
	default:
		return errors.New("configuration aliases are not supported")
	}
	return nil
}
