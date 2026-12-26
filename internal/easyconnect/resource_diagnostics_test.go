package easyconnect

import (
	"errors"
	"io"
	"strings"
	"testing"

	diag "uneasyconnect/internal/diagnostic"
)

func TestTunnelResourceDiagnostics(t *testing.T) {
	for _, tt := range []struct{ records, want string }{
		{"", "未下发可用资源"},
		{`<Rc type="0" host="https://private.test"/>`, "仅下发了 WebVPN"},
		{`<Rc type="1" host="private.test" port="bad"/>`, "资源规则无效"},
		{`<Rc type="2" host="private.test" proto="3"/>`, "IPv4 规则"},
		{`<Rc type="4" host="private.test"/>`, "没有支持的隧道资源类型"},
		{`<Rc type="1" proto="0" host="private.test" port="443"/>`, "独立 TCP 通道"},
		{`<Rc type="2" host="private.test"/>`, "L3 地址分配失败"},
	} {
		var logs strings.Builder
		ctx := diag.Start(diag.WithSink(t.Context(), func(line string) { logs.WriteString(line) }), "easyconnect")
		p, err := tunnelPolicy(ctx, []byte("<Resource><Rcs>"+tt.records+"</Rcs></Resource>"))
		if p != nil {
			err = p.counts.allocationError(io.EOF)
			if !errors.Is(err, io.EOF) {
				t.Fatal("lost transport cause")
			}
		}
		if err == nil || !strings.Contains(err.Error(), tt.want) || strings.Contains(err.Error()+logs.String(), "private") || !strings.Contains(logs.String(), "easyconnect.resources web=") {
			t.Fatal(tt.want, err, logs.String())
		}
	}
}
