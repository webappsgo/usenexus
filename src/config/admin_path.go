package config

import "strings"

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
