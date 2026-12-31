package atrust

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"time"
)

func parseIPAuthResponse(data []byte) error {
	var response authResponseSID
	if err := json.Unmarshal(data, &response); err != nil {
		return fmt.Errorf("failed to parse IP tunnel auth response: %w", err)
	}
	if response.Code != 0 {
		return fmt.Errorf("IP tunnel authentication failed (code %d): %s", response.Code, response.Message)
	}
	return nil
}

func readIPTunnelResponses(reader io.Reader) (net.IP, error) {
	method := make([]byte, 2)
	if _, err := io.ReadFull(reader, method); err != nil {
		return nil, lineFailure(err)
	}
	if method[0] != 0x05 || method[1] != 0xD0 {
		return nil, lineFailure(fmt.Errorf("unexpected IP tunnel auth method response: %x", method))
	}

	authHeader := make([]byte, 4)
	if _, err := io.ReadFull(reader, authHeader); err != nil {
		return nil, lineFailure(err)
	}
	if authHeader[0] != 0x53 {
		return nil, fmt.Errorf("unexpected IP tunnel auth response version: 0x%02x", authHeader[0])
	}
	authLength := int(binary.BigEndian.Uint16(authHeader[2:4]))
	authPayload := make([]byte, authLength)
	if _, err := io.ReadFull(reader, authPayload); err != nil && authHeader[1] == 0 {
		return nil, lineFailure(err)
	}
	if authHeader[1] != 0 {
		return nil, fmt.Errorf("IP tunnel authentication status %d", authHeader[1])
	}
	if err := parseIPAuthResponse(authPayload); err != nil {
		return nil, err
	}

	vipHeader := make([]byte, 4)
	if _, err := io.ReadFull(reader, vipHeader); err != nil {
		return nil, lineFailure(err)
	}
	vipLength, err := parseInitialVIPHeader(vipHeader)
	if err != nil {
		return nil, err
	}
	if vipLength != 6 {
		return nil, fmt.Errorf("unexpected non-IPv4 VIP response")
	}
	vipData := make([]byte, vipLength)
	if _, err := io.ReadFull(reader, vipData); err != nil {
		return nil, lineFailure(err)
	}
	return net.IPv4(vipData[0], vipData[1], vipData[2], vipData[3]), nil
}

func (c *Client) getIP(parent context.Context) error {
	if parent == nil {
		parent = context.Background()
	}
	request := func(line nodeLine) (net.IP, error) {
		ctx, cancel := context.WithTimeout(parent, 10*time.Second)
		defer cancel()
		conn, err := c.dialNode(ctx, line)
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		stop := context.AfterFunc(ctx, func() { _ = conn.NetConn().Close() })
		defer stop()
		deadline, _ := ctx.Deadline()
		if err := conn.SetDeadline(deadline); err != nil {
			return nil, err
		}
		sid, err := c.sessionSID()
		if err != nil {
			return nil, err
		}
		authPayload, err := json.Marshal(authRequestSID{Sid: sid})
		if err != nil {
			return nil, fmt.Errorf("failed to marshal IP tunnel auth request: %w", err)
		}
		msg := wrapAuthReqData(authPayload, 1)
		if _, err := conn.Write(msg); err != nil {
			return nil, lineFailure(err)
		}

		return readIPTunnelResponses(conn)
	}
	ip, err := withNode(parent, c, c.MajorNodeGroup, request)
	if err != nil {
		return err
	}
	c.setIP(ip)
	log.Printf("Received IP: %s", ip.String())
	return nil
}
