package client

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

const DefaultGatewayListen = "127.0.0.1:17890"

// GatewaySettings is shared by TUN and unified SOCKS5 profiles. Routes is
// indexed by canonical target[:port]. A missing port means all ports.
type GatewaySettings struct {
	Listen string            `yaml:"listen"`
	Routes map[string]string `yaml:"routes,omitempty"`
	file   ProfileFile
}

type networkFile struct {
	Socks  *socksSettings `yaml:"socks,omitempty"`
	Routes []networkRule  `yaml:"routes,omitempty"`
}

type socksSettings struct {
	Listen string `yaml:"listen"`
}

type networkRule struct {
	Target  string    `yaml:"target"`
	Port    yaml.Node `yaml:"port,omitempty"`
	Profile string    `yaml:"profile"`
}

func (g GatewaySettings) validate() error {
	addr, err := netip.ParseAddrPort(g.Listen)
	if err != nil || !addr.Addr().IsLoopback() || addr.Addr().Zone() != "" || addr.Port() == 0 || addr.String() != g.Listen {
		return errors.New("统一 SOCKS5 需要回环 IP 和非零端口")
	}
	for key, owner := range g.Routes {
		canonical, err := NetworkRuleKey(SplitNetworkRule(key))
		if err != nil || canonical != key || owner == "" || strings.TrimSpace(owner) != owner {
			return errors.New("请检查冲突规则的目标地址、端口和使用连接")
		}
	}
	return nil
}

func decodeSettings(data []byte, out any) bool {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	return dec.Decode(out) == nil && dec.Decode(new(yaml.Node)) == io.EOF
}

func readSettings(path string) (GatewaySettings, error) {
	var g GatewaySettings
	data, err := os.ReadFile(path)
	if err != nil {
		return g, err
	}
	var f networkFile
	if decodeSettings(data, &f) && (f.Socks != nil || f.Routes != nil) {
		g.Listen = DefaultGatewayListen
		if f.Socks != nil {
			g.Listen = f.Socks.Listen
		}
		g.Routes = make(map[string]string, len(f.Routes))
		for i, rule := range f.Routes {
			var port string
			if !rule.Port.IsZero() {
				// Only an omitted port means all ports. Avoid implicit YAML
				// conversions such as rounding a fractional number to an int.
				port = rule.Port.Value
				if rule.Port.Kind != yaml.ScalarNode || rule.Port.Tag == "!!null" || strings.TrimSpace(port) == "" {
					return g, fmt.Errorf("冲突规则第 %d 行的端口须为 1 至 65535", i+1)
				}
			}
			key, err := NetworkRuleKey(rule.Target, port)
			if err != nil {
				return g, fmt.Errorf("冲突规则第 %d 行：%w", i+1, err)
			}
			if _, ok := g.Routes[key]; ok {
				return g, fmt.Errorf("冲突规则第 %d 行的目标地址和端口重复", i+1)
			}
			g.Routes[key] = rule.Profile
		}
	} else {
		// Legacy socks.yaml only supported exact host:port rules. Never
		// reinterpret malformed old entries as broader all-port rules.
		if !decodeSettings(data, &g) {
			return g, errors.New("网络设置格式错误，请检查 socks.listen 和 routes")
		}
		for key := range g.Routes {
			host, port, err := unifiedTarget(key)
			if err != nil || key != net.JoinHostPort(host, strconv.Itoa(int(port))) {
				return g, errors.New("旧版冲突规则需要小写域名或 IPv4 地址及端口")
			}
		}
	}
	g.file.Path = path
	g.file.revision = sha256.Sum256(data)
	return g, g.validate()
}

func LoadGatewaySettings(path string) (GatewaySettings, error) {
	if path == "" {
		root, err := os.UserConfigDir()
		if err != nil {
			return GatewaySettings{}, err
		}
		path = filepath.Join(root, "UnEasyConnect", "profiles", "settings", "network.yaml")
	}
	g, err := readSettings(path)
	if !errors.Is(err, os.ErrNotExist) {
		return g, err
	}
	if filepath.Base(path) == "network.yaml" {
		g, err = readSettings(filepath.Join(filepath.Dir(path), "socks.yaml"))
		if err == nil {
			// Creation is exclusive. Another session may have migrated or
			// edited the file concurrently. Keep read-only profiles usable.
			if err := g.Save(path); err != nil {
				if current, e := readSettings(path); !errors.Is(e, os.ErrNotExist) {
					return current, e
				}
			}
			return g, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return g, err
		}
	}
	return GatewaySettings{Listen: DefaultGatewayListen}, nil
}

func (g *GatewaySettings) Save(path string) error {
	if err := g.validate(); err != nil {
		return err
	}
	f := networkFile{Socks: &socksSettings{Listen: g.Listen}}
	for _, key := range slices.Sorted(maps.Keys(g.Routes)) {
		target, port := SplitNetworkRule(key)
		r := networkRule{Target: target, Profile: g.Routes[key]}
		if port != "" {
			r.Port = yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: port}
		}
		f.Routes = append(f.Routes, r)
	}
	data, err := yaml.Marshal(f)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	return g.file.writeProfile(path, data)
}
