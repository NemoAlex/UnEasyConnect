//go:build !windows

package client

import (
	"os"
	"syscall"
)

// A sudo TUN session must not leave the user with a root-only profile.
func preserveProfileOwner(tmp *os.File, info os.FileInfo) error {
	if os.Geteuid() != 0 {
		return nil
	}
	stat := info.Sys().(*syscall.Stat_t)
	return tmp.Chown(int(stat.Uid), int(stat.Gid))
}
