package easyconnect

import (
	"net/netip"

	"uneasyconnect/internal/protocol"
)

func NormalizeHost(name string) (string, error) { return protocol.NormalizeHost(name) }
func ValidHostIP(ip netip.Addr) bool            { return protocol.ValidHostIP(ip) }
