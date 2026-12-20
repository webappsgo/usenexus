package paths

import (
	"errors"
	"path/filepath"
	"strings"
	"unicode"
)

// SafeDirPath validates a filesystem directory override without rewriting an absolute path as relative.
func SafeDirPath(input string) (string, error) {
	if input == "" {
		return "", errors.New("empty path")
	}
	for _, character := range input {
		if unicode.IsControl(character) {
			return "", errors.New("path contains a control character")
		}
	}
	for _, segment := range strings.Split(filepath.ToSlash(input), "/") {
		if segment == ".." {
			return "", errors.New("path traversal")
		}
	}
	return filepath.Clean(input), nil
}

// Validate checks every resolved application directory before it is used.
func Validate(resolved Paths) (Paths, error) {
	checks := []struct {
		name  string
		path  string
		apply func(string)
	}{
		{"configuration", resolved.Config, func(path string) { resolved.Config = path }},
		{"data", resolved.Data, func(path string) { resolved.Data = path }},
		{"database", resolved.DB, func(path string) { resolved.DB = path }},
		{"article spool", resolved.Spool, func(path string) { resolved.Spool = path }},
		{"cache", resolved.Cache, func(path string) { resolved.Cache = path }},
		{"log", resolved.Logs, func(path string) { resolved.Logs = path }},
		{"backup", resolved.Backup, func(path string) { resolved.Backup = path }},
	}
	for _, check := range checks {
		safe, err := SafeDirPath(check.path)
		if err != nil {
			return Paths{}, errors.New(check.name + " directory: " + err.Error())
		}
		check.apply(safe)
	}
	return resolved, nil
}
