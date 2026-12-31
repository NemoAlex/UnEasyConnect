//go:build !windows

package client

import (
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

// sudo is commonly used by the CLI for TUN. Use the invoking user's data
// directory and ownership so a subsequent desktop connection can reuse it.
func dataUser() (home string, uid, gid int, err error) {
	id := os.Getenv("SUDO_UID")
	if os.Geteuid() != 0 || id == "" || id == "0" {
		home, err = os.UserHomeDir()
		return home, os.Geteuid(), os.Getegid(), err
	}
	u, err := user.LookupId(id)
	if err != nil {
		return "", 0, 0, err
	}
	uid, err = strconv.Atoi(u.Uid)
	if err != nil {
		return "", 0, 0, err
	}
	gid, err = strconv.Atoi(u.Gid)
	return u.HomeDir, uid, gid, err
}

func localDataDir() (string, error) {
	home, _, _, err := dataUser()
	if err != nil {
		return "", err
	}
	base := os.Getenv("XDG_DATA_HOME")
	if runtime.GOOS == "darwin" {
		base = filepath.Join(home, "Library", "Application Support")
	} else if !filepath.IsAbs(base) {
		base = filepath.Join(home, ".local", "share")
	}
	return filepath.Join(base, "UnEasyConnect", "data"), nil
}

func ownLocalFile(f *os.File) error {
	if os.Geteuid() != 0 {
		return nil
	}
	_, uid, gid, err := dataUser()
	if err != nil {
		return err
	}
	return f.Chown(uid, gid)
}

func makeDataDir(dir string) error {
	if os.Geteuid() != 0 {
		return os.MkdirAll(dir, 0700)
	}
	if _, err := os.Stat(dir); err == nil {
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := makeDataDir(filepath.Dir(dir)); err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		if os.IsExist(err) {
			return nil
		}
		return err
	}
	f, err := os.OpenFile(dir, os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	return ownLocalFile(f)
}

func lockLocalData(dir string) (*os.File, error) {
	_, uid, _, err := dataUser()
	if err != nil {
		return nil, err
	}
	if err = makeDataDir(dir); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(dir, os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err == nil && (int(st.Sys().(*syscall.Stat_t).Uid) != uid || st.Mode().Perm()&0077 != 0) {
		err = errors.New("本地数据目录的所有者或访问权限不安全")
	}
	if err == nil {
		err = unix.Flock(int(f.Fd()), unix.LOCK_EX)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}
