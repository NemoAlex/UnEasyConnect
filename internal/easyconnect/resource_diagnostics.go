package easyconnect

import (
	"context"
	"errors"
	"fmt"

	diag "uneasyconnect/internal/diagnostic"
)

type resourceCounts struct{ web, tcp, l3, other int }

func countResources(records []policyRecord) resourceCounts {
	var n resourceCounts
	for _, r := range records {
		switch r.Type {
		case "0":
			n.web++
		case "1":
			n.tcp++
		case "2":
			n.l3++
		default:
			n.other++
		}
	}
	return n
}

// Keep names, hosts and other gateway data out of diagnostic messages.
func (n resourceCounts) summary() string {
	switch {
	case n.web+n.tcp+n.l3+n.other == 0:
		return "VPN 服务器未下发资源"
	case n.tcp+n.l3+n.other == 0:
		return "VPN 服务器仅下发了 WebVPN 资源"
	case n.web+n.l3+n.other == 0:
		return "VPN 服务器仅下发了 TCP 应用资源"
	case n.web+n.tcp+n.other == 0:
		return "VPN 服务器仅下发了 L3 资源"
	}
	return fmt.Sprintf("VPN 服务器下发了 WebVPN %d 项、TCP %d 项、L3 %d 项、其他 %d 项", n.web, n.tcp, n.l3, n.other)
}

func (n resourceCounts) allocationError(err error) error {
	if n.tcp > 0 && n.l3 == 0 {
		return fmt.Errorf("%s，TCP 应用需要 VPN 服务器允许分配 L3 地址。当前不支持独立 TCP 通道。地址分配失败（%w）", n.summary(), err)
	}
	return fmt.Errorf("%s，L3 地址分配失败（%w）", n.summary(), err)
}

// No positive access decision is made here. Only the compiled policy
// determines the permitted destination, transport and port.
func tunnelPolicy(ctx context.Context, data []byte) (*ResourcePolicy, error) {
	doc, err := readResourceDocument(data)
	if err != nil {
		return nil, err
	}
	n := countResources(doc.Records)
	diag.Printf(ctx, "easyconnect.resources web=%d tcp=%d l3=%d other=%d", n.web, n.tcp, n.l3, n.other)
	p, err := compilePolicy(ctx, data, doc)
	if err != nil {
		return nil, fmt.Errorf("%s，资源规则无效或暂不支持（%w）", n.summary(), err)
	}
	if !p.hasUsableRule() {
		switch {
		case n.tcp+n.l3 > 0:
			return nil, fmt.Errorf("%s，没有可用于隧道的 IPv4 规则，请检查资源地址、协议和授权范围", n.summary())
		case n.other > 0:
			return nil, fmt.Errorf("%s，当前没有支持的隧道资源类型", n.summary())
		case n.web > 0:
			return nil, errors.New("VPN 服务器仅下发了 WebVPN 资源，当前客户端不支持 WebVPN 门户，请使用 VPN 服务器网页或官方客户端")
		default:
			return nil, errors.New("VPN 服务器未下发可用资源，请联系管理员确认账号授权")
		}
	}
	p.counts = n
	p.entries = catalog(doc, p)
	return p, nil
}
