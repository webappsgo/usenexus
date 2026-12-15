package store

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"
)

func TestClusterJoinTokenIsBoundToHostname(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	now := time.Now().UTC()
	const tokenHash = "a6f8e768f386e56b5d6c2d5e19d65ba65b59eb25b934eccecb35b1d98e9a20af"
	if err := database.CreateClusterJoinToken(ctx, ClusterJoinToken{ID: "join-token-id", TokenHash: tokenHash, CreatedBy: "primary", Hostname: "node-two.example.test", Label: "secondary", CreatedAt: now, ExpiresAt: now.Add(15 * time.Minute)}); err != nil {
		t.Fatal(err)
	}
	node := ClusterNode{ID: "node-two", DisplayName: "Node Two", Hostname: "other.example.test", SystemInfo: json.RawMessage(`{}`)}
	if err := database.RegisterClusterNodeWithToken(ctx, tokenHash, node, now); err == nil {
		t.Fatal("a token was accepted for a hostname other than its bound host")
	}
	node.Hostname = "NODE-TWO.EXAMPLE.TEST"
	if err := database.RegisterClusterNodeWithToken(ctx, tokenHash, node, now); err != nil {
		t.Fatalf("hostname-bound token did not accept case-insensitive match: %v", err)
	}
}
