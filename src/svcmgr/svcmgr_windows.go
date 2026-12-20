//go:build windows

package svcmgr

import (
	"errors"

	"golang.org/x/sys/windows"
)

func isServiceAdministrator() bool {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &token); err != nil {
		return false
	}
	defer token.Close()
	return token.IsElevated()
}
func serviceUID() int          { return 0 }
func canEscalateService() bool { return false }
func execServiceElevated([]string) error {
	return errors.New("restart the command from an elevated Administrator prompt")
}
