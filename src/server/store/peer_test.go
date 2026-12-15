package store

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func openPeerTestStore(t *testing.T) *Store {
	t.Helper()
	base := filepath.Join(os.TempDir(), "webappsgo")
	if err := os.MkdirAll(base, 0755); err != nil {
		t.Fatal(err)
	}
	directory, err := os.MkdirTemp(base, "usenexus-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	database, err := Open(context.Background(), "sqlite", "", filepath.Join(directory, "peers.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	return database
}

func TestPeerLifecycleKeepsCredentialCiphertextOutOfJSON(t *testing.T) {
	ctx := context.Background()
	database := openPeerTestStore(t)
	created, err := database.CreatePeer(ctx, Peer{
		Hostname: "NEWS.Example.Test", Port: 563, TLS: true, Direction: "both", AuthUser: "feed-user",
		CredentialCiphertext: []byte("encrypted-secret"), Wildmat: "comp.*,!comp.binaries.*", Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if created.ID == "" || created.Hostname != "news.example.test" || !created.HasCredentials || string(created.CredentialCiphertext) != "encrypted-secret" {
		t.Fatalf("created peer = %+v", created)
	}
	encoded, err := json.Marshal(created)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "encrypted-secret") || strings.Contains(string(encoded), "CredentialCiphertext") {
		t.Fatalf("peer JSON leaked credential bytes: %s", encoded)
	}

	byID, err := database.PeerByID(ctx, created.ID)
	if err != nil || byID.ID != created.ID || string(byID.CredentialCiphertext) != "encrypted-secret" {
		t.Fatalf("peer lookup = %+v, %v", byID, err)
	}
	listed, err := database.ListPeers(ctx)
	if err != nil || len(listed) != 1 || listed[0].ID != created.ID {
		t.Fatalf("peer list = %+v, %v", listed, err)
	}

	byID.Port = 119
	byID.TLS = false
	byID.Wildmat = "*"
	byID.CredentialCiphertext = nil
	updated, err := database.UpdatePeer(ctx, byID)
	if err != nil || updated.Port != 119 || updated.TLS || string(updated.CredentialCiphertext) != "encrypted-secret" {
		t.Fatalf("peer update preserving credential = %+v, %v", updated, err)
	}
	updated.CredentialCiphertext = []byte("replacement-ciphertext")
	updated, err = database.UpdatePeer(ctx, updated)
	if err != nil || string(updated.CredentialCiphertext) != "replacement-ciphertext" {
		t.Fatalf("peer credential replacement = %+v, %v", updated, err)
	}
	if err := database.DeletePeer(ctx, created.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := database.PeerByID(ctx, created.ID); !errors.Is(err, ErrPeerNotFound) {
		t.Fatalf("deleted peer lookup error = %v", err)
	}
	if err := database.DeletePeer(ctx, created.ID); !errors.Is(err, ErrPeerNotFound) {
		t.Fatalf("second peer deletion error = %v", err)
	}
}

func TestPeerValidationRejectsInvalidConnectionSettings(t *testing.T) {
	ctx := context.Background()
	database := openPeerTestStore(t)
	for _, peer := range []Peer{
		{Hostname: "https://news.example.test", Port: 563, Direction: "both"},
		{Hostname: "news.example.test", Port: 0, Direction: "both"},
		{Hostname: "news.example.test", Port: 563, Direction: "sideways"},
		{Hostname: "news.example.test", Port: 563, Direction: "both", Wildmat: "bad\nfilter"},
	} {
		if _, err := database.CreatePeer(ctx, peer); err == nil {
			t.Fatalf("invalid peer was accepted: %+v", peer)
		}
	}
	if _, err := database.PeerByID(ctx, "missing"); !errors.Is(err, ErrPeerNotFound) {
		t.Fatalf("missing peer lookup error = %v", err)
	}
	if _, err := database.UpdatePeer(ctx, Peer{ID: "missing", Hostname: "news.example.test", Port: 563, Direction: "out", Enabled: true}); !errors.Is(err, ErrPeerNotFound) {
		t.Fatalf("missing peer update error = %v", err)
	}
}
