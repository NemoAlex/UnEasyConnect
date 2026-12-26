//go:build !windows

package browserlogin

import (
	"os"
	"os/exec"
)

func startCASBrowser(cmd *exec.Cmd, in, out *os.File) error {
	cmd.ExtraFiles = []*os.File{in, out}
	return cmd.Start()
}
