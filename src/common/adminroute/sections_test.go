package adminroute

import "testing"

func TestRootSectionsReserveEveryFixedAndProjectRoute(t *testing.T) {
	for _, name := range []string{
		"admins", "agents", "backup", "branding", "email", "groups", "logs",
		"maintenance", "network", "nodes", "orgs", "peer-controls", "peers",
		"scheduler", "security", "settings", "users", "web",
	} {
		if !IsReservedUsername(name) {
			t.Errorf("IsReservedUsername(%q) = false", name)
		}
	}
	if IsReservedUsername("ordinary-admin") {
		t.Fatal("ordinary administrator username was reserved")
	}
}

func TestIsValidRootChildAllowsOnlySectionsAndCurrentAdmin(t *testing.T) {
	if !IsValidRootChild("groups", "alice") {
		t.Fatal("project admin section was rejected")
	}
	if !IsValidRootChild("alice", "alice") {
		t.Fatal("current administrator profile segment was rejected")
	}
	if IsValidRootChild("unknown", "alice") {
		t.Fatal("unknown admin root child was accepted")
	}
}
