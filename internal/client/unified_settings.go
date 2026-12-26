package client

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

const DefaultGatewayListen = "127.0.0.1:17890"

// GatewaySettings is shared by all unified profiles in a Manager.
// ProfileFile supplies revision-checked atomic saves, not profile fields.
type GatewaySettings struct {
	Listen string            `yaml:"listen"`
	Routes map[string]string `yaml:"routes,omitempty"`
	file   ProfileFile
}

func (g GatewaySettings) validate() error {
	addr, err := netip.ParseAddrPort(g.Listen)
	if err != nil || !addr.Addr().IsLoopback() || addr.Addr().Zone() != "" || addr.Port() == 0 || addr.String() != g.Listen {
		return errors.New("统一 SOCKS5 网关需要回环 IP 和非零端口")
	}
	for key, owner := range g.Routes {
		host, port, err := unifiedTarget(key)
		if err != nil || key != net.JoinHostPort(host, strconv.Itoa(int(port))) || strings.TrimSpace(owner) == "" {
			return errors.New("冲突规则需要小写域名或 IPv4、端口及连接标识")
		}
	}
	return nil
}

func LoadGatewaySettings(path string) (GatewaySettings, error) {
	var g GatewaySettings
	if path == "" {
		root, err := os.UserConfigDir()
		if err != nil {
			return g, err
		}
		path = filepath.Join(root, "UnEasyConnect", "profiles", "settings", "socks.yaml")
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		g.Listen = DefaultGatewayListen
		return g, nil
	}
	if err != nil {
		return g, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if dec.Decode(&g) != nil || dec.Decode(new(yaml.Node)) != io.EOF {
		return g, errors.New("统一 SOCKS5 网关设置格式错误，请检查 listen 和 routes")
	}
	g.file.Path = path
	g.file.revision = sha256.Sum256(data)
	return g, g.validate()
}

func (g *GatewaySettings) Save(path string) error {
	if err := g.validate(); err != nil {
		return err
	}
	data, err := yaml.Marshal(g)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	return g.file.writeProfile(path, data)
}
