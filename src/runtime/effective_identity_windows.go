//go:build windows

package runtime

import "os/user"

func effectiveIdentity() string {
	account, err := user.Current()
	if err != nil || account.Username == "" {
		return "unknown"
	}
	return account.Username
}
