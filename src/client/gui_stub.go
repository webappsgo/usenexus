//go:build !gui || (!linux && !darwin && !windows)

package main

import (
	"errors"

	"github.com/webappsgo/usenexus/src/client/tui"
)

func nativeGUIAvailable() bool { return false }

func launchNativeGUI(tui.Options, func(string) error) error {
	return &cliError{2, errors.New("native GUI is unavailable in this build")}
}
