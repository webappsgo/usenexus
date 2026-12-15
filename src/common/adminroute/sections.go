package adminroute

import "strings"

// rootSections contains the fixed first path segments beneath the admin root.
var rootSections = map[string]struct{}{
	"admins": {}, "agents": {}, "announcements": {}, "backup": {}, "branding": {},
	"breaches": {}, "cluster": {}, "compliance": {}, "database": {}, "domains": {},
	"email": {}, "footer": {}, "groups": {}, "info": {}, "logs": {},
	"maintenance": {}, "metrics": {}, "moderation": {}, "network": {}, "nodes": {},
	"notifications": {}, "notify": {}, "orgs": {},
	"pages": {}, "peer-controls": {}, "peers": {}, "privacy": {}, "reports": {},
	"restart": {}, "roles": {}, "scheduler": {}, "security": {}, "seo": {},
	"settings": {}, "setup": {}, "ssl": {}, "stats": {}, "status": {},
	"tracking": {}, "update": {}, "updates": {}, "url": {}, "users": {}, "web": {},
}

// IsReservedUsername reports whether a username would collide with an admin section.
func IsReservedUsername(username string) bool {
	_, exists := rootSections[strings.ToLower(strings.TrimSpace(username))]
	return exists
}

// IsValidRootChild reports whether a direct child is a fixed section or the current admin.
func IsValidRootChild(child, currentAdmin string) bool {
	child = strings.ToLower(strings.TrimSpace(child))
	if _, exists := rootSections[child]; exists {
		return true
	}
	return child != "" && child == strings.ToLower(strings.TrimSpace(currentAdmin))
}
