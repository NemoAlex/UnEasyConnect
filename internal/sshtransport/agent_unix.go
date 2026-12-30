//go:build !windows

package sshtransport

import (
	"context"
	"net"
	"os"
)

func dialAgent(ctx context.Context) (net.Conn, error) {
	sock := os.Getenv("SSH_AUTH_SOCK")
	if sock == "" {
		return nil, os.ErrNotExist
	}
	return (&net.Dialer{}).DialContext(ctx, "unix", sock)
}
