//go:build windows

package updater

import (
	"fmt"

	"golang.org/x/sys/windows"
)

func validateWindowsAttemptOwner(path string) error {
	current, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return fmt.Errorf("inspect update service identity: %w", err)
	}
	descriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("inspect update attempt marker owner: %w", err)
	}
	if descriptor == nil {
		return fmt.Errorf("update attempt marker has no owner")
	}
	owner, _, err := descriptor.Owner()
	if err != nil || owner == nil || !owner.Equals(current.User.Sid) {
		return fmt.Errorf("update attempt marker is not owned by the service account")
	}
	return nil
}
