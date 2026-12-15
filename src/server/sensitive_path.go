package server

import "strings"

func redactedSensitivePath(path string) string {
	for _, prefix := range []string{
		"/server/auth/password/reset/",
		"/server/auth/verify/",
		"/server/auth/activate/",
		"/server/auth/invite/",
	} {
		if strings.HasPrefix(path, prefix) {
			return prefix + "{token}"
		}
	}
	parts := strings.Split(path, "/")
	if len(parts) >= 5 && parts[1] == "orgs" && parts[3] == "invites" {
		parts[4] = "{token}"
		return strings.Join(parts, "/")
	}
	if len(parts) >= 6 && parts[1] == "orgs" && parts[3] == "email" && parts[4] == "verify" {
		parts[5] = "{token}"
		return strings.Join(parts, "/")
	}
	return path
}
