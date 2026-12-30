//go:build !windows

package client

import (
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"syscall"
)

// Run profile commands as the original sudo user.
func prepareUserCommand(cmd *exec.Cmd) error {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	id := os.Getenv("SUDO_UID")
	if os.Geteuid() != 0 || id == "" || id == "0" {
		return nil
	}
	u, err := user.LookupId(id)
	if err != nil {
		return err
	}
	uid, err := strconv.ParseUint(id, 10, 32)
	if err != nil {
		return err
	}
	gid, err := strconv.ParseUint(u.Gid, 10, 32)
	if err != nil {
		return err
	}
	groups, err := u.GroupIds()
	if err != nil {
		return err
	}
	cred := &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}
	for _, group := range groups {
		n, err := strconv.ParseUint(group, 10, 32)
		if err != nil {
			return err
		}
		cred.Groups = append(cred.Groups, uint32(n))
	}
	cmd.SysProcAttr.Credential = cred
	cmd.Env = append(os.Environ(), "HOME="+u.HomeDir, "USER="+u.Username, "LOGNAME="+u.Username)
	return nil
}
