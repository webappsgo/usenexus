package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

var dropInLayoutWarnings = struct {
	sync.Mutex
	seen map[string]bool
}{seen: make(map[string]bool)}

func dropInDirectory(configPath string) (string, []string, error) {
	configDir := filepath.Dir(configPath)
	current := filepath.Join(configDir, "server.d")
	legacy := filepath.Join(configDir, "yaml.d")
	_, currentErr := os.Lstat(current)
	_, legacyErr := os.Lstat(legacy)
	if currentErr != nil && !errors.Is(currentErr, os.ErrNotExist) {
		return "", nil, fmt.Errorf("inspect configuration drop-in directory: %w", currentErr)
	}
	if legacyErr != nil && !errors.Is(legacyErr, os.ErrNotExist) {
		return "", nil, fmt.Errorf("inspect legacy configuration drop-in directory: %w", legacyErr)
	}
	if currentErr == nil {
		if legacyErr == nil {
			return current, oneDropInWarning(configDir, "ignored legacy yaml.d directory because server.d exists"), nil
		}
		return current, nil, nil
	}
	if legacyErr != nil {
		return current, nil, nil
	}
	if err := os.Rename(legacy, current); err == nil {
		return current, nil, nil
	}
	return legacy, oneDropInWarning(configDir, "could not rename yaml.d to server.d; reading the legacy directory"), nil
}

func oneDropInWarning(configDir, message string) []string {
	dropInLayoutWarnings.Lock()
	defer dropInLayoutWarnings.Unlock()
	if dropInLayoutWarnings.seen[configDir] {
		return nil
	}
	dropInLayoutWarnings.seen[configDir] = true
	return []string{message}
}
