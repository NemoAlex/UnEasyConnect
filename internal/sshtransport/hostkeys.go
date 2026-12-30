package sshtransport

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/fips140"
	"errors"
	"fmt"
	"net"
	"os"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// UnknownKey is returned before sending credentials. Changed or revoked
// keys and strict host policies never produce a confirmable error.
type UnknownKey struct{ Address, Algorithm, Fingerprint string }

func (e *UnknownKey) Error() string {
	return fmt.Sprintf("未知 SSH 主机公钥 %s %s，请核对后加入 known_hosts，末跳也可填写主机指纹", e.Algorithm, e.Fingerprint)
}

func (h hop) hostKeyConfig(home, approved string, remote net.Addr) (*ssh.ClientConfig, error) {
	cfg := &ssh.ClientConfig{User: h.username}
	if h.fingerprint != "" {
		cfg.HostKeyCallback = func(_ string, _ net.Addr, key ssh.PublicKey) error {
			if ssh.FingerprintSHA256(key) != h.fingerprint {
				return errors.New("SSH 主机指纹与指定值不符，已拒绝连接")
			}
			return nil
		}
		return cfg, nil
	}
	file, err := h.file(home, h.known)
	if err != nil {
		return nil, err
	}
	check, err := knownhosts.New(file)
	if err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("无法读取 SSH known_hosts: %w", err)
	}
	if check != nil {
		cfg.HostKeyAlgorithms = knownHostAlgorithms(check, h.address(), remote)
	}
	cfg.HostKeyCallback = func(addr string, remote net.Addr, key ssh.PublicKey) error {
		if check != nil {
			err := check(addr, remote, key)
			if err == nil {
				return nil
			}
			var revoked *knownhosts.RevokedError
			var mismatch *knownhosts.KeyError
			switch {
			case errors.As(err, &revoked):
				return fmt.Errorf("SSH 主机公钥已被撤销，已拒绝连接，请核对 known_hosts 第 %d 行", revoked.Revoked.Line)
			case !errors.As(err, &mismatch):
				return fmt.Errorf("SSH 主机公钥验证失败: %w", err)
			case len(mismatch.Want) > 0:
				return fmt.Errorf("SSH 主机公钥与 known_hosts 不匹配，已拒绝连接。服务器提供 %s %s，请核对 known_hosts 第 %d 行", key.Type(), ssh.FingerprintSHA256(key), mismatch.Want[0].Line)
			}
		}
		if h.strict {
			return errors.New("StrictHostKeyChecking 要求预先将 SSH 主机公钥加入 known_hosts")
		}
		pin := ssh.FingerprintSHA256(key)
		if approved != "" {
			if approved == pin {
				return nil
			}
			return errors.New("SSH 主机公钥与本次连接确认的指纹不符")
		}
		return &UnknownKey{addr, key.Type(), pin}
	}
	return cfg, nil
}

// knownhosts exposes matching entries through KeyError.Want. Use a local
// placeholder for lookup so hashed names, patterns and ports match exactly
// as they will during verification. The real callback still checks the key.
func knownHostAlgorithms(check ssh.HostKeyCallback, address string, remote net.Addr) []string {
	probe, err := ssh.NewPublicKey(make(ed25519.PublicKey, ed25519.PublicKeySize))
	if err != nil {
		return nil
	}
	var mismatch *knownhosts.KeyError
	if !errors.As(check(address, remote, probe), &mismatch) || len(mismatch.Want) == 0 {
		return nil
	}
	// Want includes CA keys without their marker. A CA's key type says
	// nothing about the host certificate. Keep library defaults in that case.
	if hasHostCA(mismatch.Want) {
		return nil
	}
	types := make(map[string]bool)
	for _, entry := range mismatch.Want {
		types[entry.Key.Type()] = true
	}
	var algorithms []string
	for _, name := range []string{ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521} {
		if types[name] {
			algorithms = append(algorithms, name)
		}
	}
	// A stored RSA public key also supports SHA-2 signatures.
	if types[ssh.KeyAlgoRSA] {
		algorithms = append(algorithms, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512)
		if !fips140.Enabled() {
			algorithms = append(algorithms, ssh.KeyAlgoRSA)
		}
	}
	return algorithms
}

// Entries refer to the single UserKnownHostsFile, in file order. If we
// cannot inspect the matching lines, leave negotiation to the SSH library.
func hasHostCA(entries []knownhosts.KnownKey) bool {
	f, err := os.Open(entries[0].Filename)
	if err != nil {
		return true
	}
	defer f.Close()
	scan := bufio.NewScanner(f)
	for line := 1; scan.Scan(); line++ {
		if line != entries[0].Line {
			continue
		}
		if bytes.HasPrefix(bytes.TrimSpace(scan.Bytes()), []byte("@cert-authority")) {
			return true
		}
		entries = entries[1:]
		if len(entries) == 0 {
			return false
		}
	}
	return true
}
