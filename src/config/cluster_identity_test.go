package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateClusterIdentityEnforcesIdentityRules(t *testing.T) {
	valid := ClusterIdentityConfig{ID: "node-1", DisplayName: "Primary", PublicURL: "https://node.example.test"}
	if err := ValidateClusterIdentity(valid, false); err != nil {
		t.Fatalf("valid identity rejected: %v", err)
	}
	for _, test := range []struct {
		name     string
		identity ClusterIdentityConfig
		joined   bool
	}{
		{name: "uppercase ID", identity: ClusterIdentityConfig{ID: "Node-1", DisplayName: "Primary"}},
		{name: "joined node without ID", identity: ClusterIdentityConfig{DisplayName: "Primary"}, joined: true},
		{name: "empty display name", identity: ClusterIdentityConfig{ID: "node-1"}},
		{name: "newline in URL", identity: ClusterIdentityConfig{ID: "node-1", DisplayName: "Primary", PublicURL: "https://node.example.test\nHost:evil"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := ValidateClusterIdentity(test.identity, test.joined); err == nil {
				t.Fatal("invalid cluster identity was accepted")
			}
		})
	}
}

func TestSaveClusterIdentityUpdatesOnlyClusterSettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	original := "server:\n  port: 8080\n  branding:\n    title: Nexus\n"
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	identity := ClusterIdentityConfig{ID: "node-primary", DisplayName: "Primary node", PublicURL: "https://primary.example.test"}
	if err := SaveClusterIdentity(path, identity, false); err != nil {
		t.Fatalf("save cluster identity: %v", err)
	}
	saved, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"port: 8080", "title: Nexus", "id: node-primary", "display_name: Primary node", "public_url: https://primary.example.test"} {
		if !strings.Contains(string(saved), expected) {
			t.Errorf("saved configuration omitted %q: %s", expected, saved)
		}
	}
	if err := SaveClusterIdentity("", identity, false); err == nil {
		t.Fatal("empty configuration path was accepted")
	}
}
