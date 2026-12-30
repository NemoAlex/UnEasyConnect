package topsec

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
)

// TunnelError does not include the server's echoed session identifier.
type TunnelError struct{ Code int }

func (e *TunnelError) Error() string {
	return fmt.Sprintf("TopSAP VPN 服务器拒绝建立数据隧道（错误码 %d）", e.Code)
}

// validateTunnelLoginAck follows ProcessReceivedDataFromServer/IsLoginAck.
// In particular a type 8 error may have a zero outer Return field.
func validateTunnelLoginAck(f Frame) error {
	if f.Version != 1 || f.Compressed() {
		return errors.New("TopSAP 隧道握手响应版本或压缩方式不受支持")
	}
	if f.Type == 8 {
		var v struct {
			Code json.RawMessage `json:"req_packet"`
		}
		if json.Unmarshal(f.Payload, &v) != nil || len(v.Code) == 0 || string(v.Code) == "null" {
			return errors.New("invalid TopSAP tunnel error")
		}
		var code int
		if json.Unmarshal(v.Code, &code) != nil {
			var s string
			if json.Unmarshal(v.Code, &s) != nil {
				return errors.New("invalid TopSAP tunnel error code")
			}
			var e error
			code, e = strconv.Atoi(s)
			if e != nil {
				return errors.New("invalid TopSAP tunnel error code")
			}
		}
		if code < 0 || code > 65535 {
			return errors.New("invalid TopSAP tunnel error code")
		}
		return &TunnelError{Code: -(400 + code)}
	}
	if f.Return != 0 {
		return fmt.Errorf("TopSAP 隧道握手失败（返回码 %d）", f.Return)
	}
	if f.Type != 2 && f.Type != 4 {
		return fmt.Errorf("TopSAP 隧道握手响应类型不受支持（类型 %d）", f.Type)
	}
	return nil
}
