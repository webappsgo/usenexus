//go:build linux

package overlay

import (
	"os/exec"
	"syscall"
)

func applyParentDeathSignal(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
}
