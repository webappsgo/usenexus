//go:build windows

package updater

import "errors"

// RecoverPending is coordinated by the elevated Windows service updater.
func (Client) RecoverPending(string, string, string) (RecoveryResult, error) {
	return RecoveryResult{}, errors.New("Windows pending update recovery requires the service updater")
}
