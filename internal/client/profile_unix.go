//go:build !windows

package client

import (
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// A sudo TUN session must not leave the user with a root-only profile.
func preserveProfileOwner(tmp *os.File, info os.FileInfo) error {
	if os.Geteuid() != 0 {
		return nil
	}
	stat := info.Sys().(*syscall.Stat_t)
	return tmp.Chown(int(stat.Uid), int(stat.Gid))
}

// Lock the old inode before the final revision check. A writer opening the
// replacement will see its new revision. Closing the descriptor releases it.
func lockProfile(path string) (*os.File, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	if err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}
