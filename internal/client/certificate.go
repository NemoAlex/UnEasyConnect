package client

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"gitee.com/Trisia/gotlcp/tlcp"
	utls "github.com/refraction-networking/utls"
	"golang.org/x/term"

	"uneasyconnect/internal/atrust"
	"uneasyconnect/internal/protocol"
)

// Each entry represents one handshake. A TLCP pair must be approved together.
// Only the indices of displayed entries can be returned by the UI.
type CertificateEntry struct {
	Address string // Empty for the login gateway.
	Changed bool
	Message string
	pins    []string
}

type CertificateRequest struct {
	SSH     bool
	Server  string
	Entries []CertificateEntry
}

type CertificateUI interface {
	ConfirmCertificates(context.Context, string, CertificateRequest) []int
	CertificateSaved(string, ProfileFile)
}

// Only use the leaves presented on the failed handshake, never a CA from
// the chain or a certificate fetched on a second connection.
func gatewayCertificates(err error) ([]protocol.GatewayCertificate, bool) {
	var pin *protocol.FingerprintMismatch
	var standard *tls.CertificateVerificationError
	var tunnel *utls.CertificateVerificationError
	var national *tlcp.CertificateVerificationError
	var chain []*x509.Certificate
	switch {
	case errors.As(err, &pin):
		return pin.Certificates, len(pin.Certificates) > 0
	case errors.As(err, &standard):
		chain = standard.UnverifiedCertificates
	case errors.As(err, &tunnel):
		chain = tunnel.UnverifiedCertificates
	case errors.As(err, &national):
		if len(national.UnverifiedCertificates) < 2 {
			return nil, false
		}
		var pair []protocol.GatewayCertificate
		for i, role := range []string{"签名证书", "加密证书"} {
			c := national.UnverifiedCertificates[i]
			pair = append(pair, protocol.NewGatewayCertificate(role, c.Raw, c.NotBefore, c.NotAfter))
		}
		return pair, true
	}
	if len(chain) == 0 {
		return nil, false
	}
	c := chain[0]
	return []protocol.GatewayCertificate{protocol.NewGatewayCertificate("服务器证书", c.Raw, c.NotBefore, c.NotAfter)}, true
}

func certificateEntry(err error, address string, existing protocol.Fingerprints) (CertificateEntry, bool) {
	certs, ok := gatewayCertificates(err)
	if !ok {
		return CertificateEntry{}, false
	}
	entry := CertificateEntry{Address: address, Changed: len(existing) > 0}
	var msg strings.Builder
	switch {
	case entry.Changed:
		msg.WriteString("证书与已保存的指纹不符，可能是证书更换或节点被冒充。原指纹将保留。\n")
	case address != "":
		msg.WriteString("无法验证此隧道节点的证书。门户和隧道可能使用不同的证书。\n")
	default:
		var unknown x509.UnknownAuthorityError
		var invalid x509.CertificateInvalidError
		var hostname x509.HostnameError
		switch {
		case errors.As(err, &unknown):
			msg.WriteString("证书签发机构不受信任。")
		case errors.As(err, &hostname):
			msg.WriteString("证书与 VPN 服务器地址不匹配。")
		case errors.As(err, &invalid) && invalid.Reason == x509.Expired:
			msg.WriteString("证书已过期或尚未生效。")
		default:
			msg.WriteString("无法验证 VPN 服务器证书。")
		}
	}
	if address == "" {
		msg.WriteString("加入后，本配置将仅按指纹验证 VPN 服务器，跳过 CA、域名和有效期检查。\n")
	} else {
		msg.WriteString("仅此节点按指纹验证，跳过 CA、域名和有效期检查。\n")
	}
	seen := make(map[string]bool, len(existing))
	for pin := range existing {
		seen[fmt.Sprintf("%X", pin)] = true
	}
	for _, cert := range certs {
		role := cert.Role
		if address != "" {
			role = "隧道服务器证书"
		}
		fmt.Fprintf(&msg, "\n%s  %s 至 %s\nSHA-256\n%s\n", role, cert.NotBefore.Format(time.DateOnly), cert.NotAfter.Format(time.DateOnly), cert.SHA256)
		if !seen[cert.SHA256] {
			seen[cert.SHA256] = true
			entry.pins = append(entry.pins, cert.SHA256)
		}
	}
	entry.Message = strings.TrimSpace(msg.String())
	return entry, len(entry.pins) > 0
}

func (cfg *Config) certificateRequest(failure error) CertificateRequest {
	var cleanup *cleanupError
	var stop *stopReconnectError
	if errors.As(failure, &cleanup) || errors.As(failure, &stop) || cfg.Insecure {
		return CertificateRequest{}
	}
	request := CertificateRequest{Server: cfg.Server}
	nodes := atrust.NodeTLSErrors(failure)
	if len(nodes) == 0 {
		if entry, ok := certificateEntry(failure, "", cfg.fingerprints); ok {
			request.Entries = []CertificateEntry{entry}
		}
		return request
	}
	seen := make(map[[2]string]bool)
	for _, node := range nodes {
		if cfg.Protocol != "atrust" || node.Address == "" {
			return CertificateRequest{}
		}
		entry, ok := certificateEntry(node.Err, node.Address, cfg.tunnelPins[node.Address])
		if !ok {
			continue
		}
		key := [2]string{entry.Address, strings.Join(entry.pins, ",")}
		if !seen[key] {
			seen[key] = true
			request.Entries = append(request.Entries, entry)
		}
	}
	return request
}

func (cfg *Config) confirmGateway(ctx context.Context, failure error) error {
	request := cfg.certificateRequest(failure)
	if len(request.Entries) == 0 || ctx.Err() != nil {
		return failure
	}
	if cfg.certificateConfirmed {
		return &stopReconnectError{fmt.Errorf("仍有未确认的证书，请核对后重新连接：%w", failure)}
	}
	var ui CertificateUI
	if cfg.session != nil {
		ui = cfg.session.manager.CertificateUI
	}
	var selected []int
	if ui != nil {
		selected = ui.ConfirmCertificates(ctx, cfg.profilePath, request)
	} else {
		fd := int(os.Stdin.Fd())
		if !term.IsTerminal(fd) {
			return failure
		}
		var err error
		selected, err = terminalCertificates(ctx, fd, request)
		if err != nil {
			return err
		}
	}
	if len(selected) == 0 {
		return failure
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	file, err := cfg.saveFingerprints(request.Entries, selected)
	if err != nil {
		return &stopReconnectError{fmt.Errorf("无法保存 VPN 服务器证书白名单：%w", err)}
	}
	cfg.certificateConfirmed = true
	if ui != nil {
		ui.CertificateSaved(cfg.profilePath, file)
	}
	return nil
}

func terminalCertificates(ctx context.Context, fd int, request CertificateRequest) ([]int, error) {
	var msg strings.Builder
	fmt.Fprintf(&msg, "VPN 服务器  %s\n", request.Server)
	eligible := 0
	for i, entry := range request.Entries {
		if entry.Address != "" {
			fmt.Fprintf(&msg, "\n%d. aTrust 隧道节点  %s\n", i+1, entry.Address)
		}
		if !entry.Changed {
			eligible++
		} else if len(request.Entries) > 1 {
			fmt.Fprintln(&msg, "指纹已变更，需单独输入编号确认。")
		}
		fmt.Fprintln(&msg, entry.Message)
	}
	msg.WriteString("\n请先通过可信渠道核对指纹。无法确认时请取消连接。")
	if len(request.Entries) == 1 {
		ok, err := terminalConfirm(ctx, fd, msg.String(), "加入当前配置的白名单并重试？")
		if !ok || err != nil {
			return nil, err
		}
		return []int{0}, nil
	}
	if eligible > 0 {
		fmt.Fprintf(&msg, "\n输入 all 可全选 %d 项，跳过指纹已变更的证书。", eligible)
	}
	answer, err := terminalQuestion(ctx, fd, msg.String(), "输入已核对的编号并回车确认加入白名单（如 1,3，留空取消）：")
	if err != nil {
		return nil, err
	}
	return certificateSelection(answer, request.Entries)
}

func certificateSelection(answer string, entries []CertificateEntry) ([]int, error) {
	answer = strings.TrimSpace(answer)
	if answer == "" {
		return nil, nil
	}
	var selected []int
	if strings.EqualFold(answer, "all") {
		for i, entry := range entries {
			if !entry.Changed {
				selected = append(selected, i)
			}
		}
		if len(selected) == 0 {
			return nil, errors.New("所有证书指纹均已变更，请重新连接并按编号确认")
		}
		return selected, nil
	}
	for _, value := range strings.Split(answer, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(value))
		if err != nil || n < 1 || n > len(entries) {
			return nil, errors.New("无效的证书编号，已取消连接")
		}
		selected = append(selected, n-1)
	}
	return selected, nil
}

func terminalConfirm(ctx context.Context, fd int, message, question string) (bool, error) {
	answer, err := terminalQuestion(ctx, fd, message, question+" [y/N] ")
	return strings.EqualFold(answer, "y") || strings.EqualFold(answer, "yes"), err
}

func terminalQuestion(ctx context.Context, fd int, message, question string) (string, error) {
	prompt, err := beginPrompt(ctx)
	if err != nil {
		return "", err
	}
	defer prompt.close()
	state, err := term.GetState(fd)
	if err != nil {
		return "", err
	}
	defer term.Restore(fd, state)
	fmt.Fprint(os.Stderr, message, "\n", question)
	return prompt.read(ctx, fd)
}

// Keep the user's original spelling of existing fingerprints.
func appendFingerprints(old string, added []string) string {
	if old != "" {
		return old + ", " + strings.Join(added, ", ")
	}
	return strings.Join(added, ", ")
}

func (cfg *Config) saveFingerprints(entries []CertificateEntry, selected []int) (ProfileFile, error) {
	// A load-balanced address can have several leaves. Apply all edits to
	// one revision so a failed validation never persists a partial selection.
	byAddress := make(map[string][]string)
	for _, index := range selected {
		if index < 0 || index >= len(entries) {
			return ProfileFile{}, errors.New("无效的证书选择")
		}
		entry := entries[index]
		for _, pin := range entry.pins {
			if !slices.Contains(byAddress[entry.Address], pin) {
				byAddress[entry.Address] = append(byAddress[entry.Address], pin)
			}
		}
	}
	var edits []profileEdit
	for _, address := range slices.Sorted(maps.Keys(byAddress)) {
		keys := []string{"connection", "tls", "fingerprint"}
		if address != "" {
			keys = []string{"vpn", "atrust", "tunnel_fingerprints", address}
		}
		edits = append(edits, profileEdit{keys, func(old string) string {
			return appendFingerprints(old, byAddress[address])
		}})
	}
	return cfg.updateProfileFields(edits, func(next Config) error {
		for address := range byAddress {
			before, after := cfg.fingerprints, next.fingerprints
			if address != "" {
				before, after = cfg.tunnelPins[address], next.tunnelPins[address]
			}
			if len(after) <= len(before) {
				return errors.New("没有新的证书指纹")
			}
		}
		return nil
	})
}
