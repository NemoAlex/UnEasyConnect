package elevate

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"

	"golang.org/x/sys/unix"
)

func peerCredentials(fd int) (int, uint32, error) {
	cred, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil {
		return 0, 0, err
	}
	return int(cred.Pid), cred.Uid, nil
}
func authorize(_ context.Context, exe, path, pid string, _ chan<- uint32) error {
	const tool = "/usr/bin/pkexec"
	if _, err := os.Stat(tool); err != nil {
		return errors.New("系统TUN 需要 pkexec 和桌面 polkit 认证代理")
	}
	err := exec.Command(tool, "--disable-internal-agent", exe, helperFlag, path, pid).Run()
	if err == nil {
		return nil
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		switch exit.ExitCode() {
		case 126:
			return ErrCanceled
		case 127:
			// UKUI also reports a dismissed dialog as "Not authorized".
			// A policy denial or missing agent must not be silently ignored.
			return errDenied
		}
	}
	return fmt.Errorf("系统TUN 授权失败，请检查 polkit 认证代理或使用命令行版：%w", err)
}
