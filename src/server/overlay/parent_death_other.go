//go:build !linux

package overlay

import "os/exec"

func applyParentDeathSignal(*exec.Cmd) {}
