package config

import (
	"errors"
	"fmt"
	"strings"

	appPaths "github.com/webappsgo/usenexus/src/paths"
)

var reservedAdminPaths = map[string]struct{}{
	"about": {}, "api": {}, "assets": {}, "auth": {}, "contact": {}, "docs": {},
	"health": {}, "healthz": {}, "help": {}, "metrics": {}, "preferences": {},
	"privacy": {}, "security": {}, "static": {}, "terms": {}, "version": {}, ".well-known": {},
}

func validAdminPath(path string) bool {
	if len(path) < 2 || len(path) > 32 || strings.Trim(path, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
		return false
	}
	if path[0] == '-' || path[len(path)-1] == '-' {
		return false
	}
	_, reserved := reservedAdminPaths[path]
	return !reserved
}

// SetAdminPath normalizes a configured admin URL prefix before validating its route rules.
func (c *Config) SetAdminPath(input string) error {
	safe, err := appPaths.SafePath(input)
	if err != nil {
		return fmt.Errorf("invalid server.admin_path: %w", err)
	}
	if !validAdminPath(safe) {
		return errors.New("server.admin_path must be a non-reserved lowercase path segment of 2-32 letters, digits, or hyphens")
	}
	c.Server.AdminPath = safe
	return nil
}
