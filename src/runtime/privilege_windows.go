//go:build windows

package runtime

import (
	"log/slog"
	"os/user"
	"strings"

	"github.com/webappsgo/usenexus/src/config"
	"golang.org/x/sys/windows"
)

func prepareRuntimePrivileges(_ config.Config, options Options, _ *slog.Logger) (Options, error) {
	return options, nil
}
func PrepareServiceInstall(Options) (bool, error) { return false, nil }
func RemoveServiceAccount(string) error           { return nil }
func isElevated() bool {
	var administratorSID *windows.SID
	if err := windows.AllocateAndInitializeSid(
		&windows.SECURITY_NT_AUTHORITY,
		2,
		windows.SECURITY_BUILTIN_DOMAIN_RID,
		windows.DOMAIN_ALIAS_RID_ADMINS,
		0, 0, 0, 0, 0, 0,
		&administratorSID,
	); err != nil {
		return false
	}
	defer windows.FreeSid(administratorSID)

	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &token); err != nil {
		return false
	}
	defer token.Close()

	member, err := token.IsMember(administratorSID)
	return err == nil && member
}

func isSystemMode() bool {
	if isElevated() {
		return true
	}
	account, err := user.Current()
	return err == nil && strings.Contains(strings.ToUpper(account.Username), "\\USENEXUS")
}
