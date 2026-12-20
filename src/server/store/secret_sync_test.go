package store

import (
	"context"
	"encoding/base64"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestSharedSecretSnapshotWritesCiphertextWithVersionConflictAndDelete(t *testing.T) {
	ctx := context.Background()
	database, err := openDatabase(ctx, "sqlite", sqliteDataSource(filepath.Join(t.TempDir(), "remote.db"), false), &dbMetricObserver{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	for _, statement := range []string{
		`CREATE TABLE srv_secrets ("key" TEXT PRIMARY KEY, value_enc TEXT NOT NULL, version INTEGER NOT NULL, updated_at TEXT NOT NULL, updated_by TEXT NOT NULL)`,
		`CREATE TABLE srv_secrets_meta (id INTEGER PRIMARY KEY, version INTEGER NOT NULL, updated_at TEXT NOT NULL)`,
		`INSERT INTO srv_secrets_meta (id, version, updated_at) VALUES (1, 1, CURRENT_TIMESTAMP)`,
		`INSERT INTO srv_secrets ("key", value_enc, version, updated_at, updated_by) VALUES ('server.token', 'enc:v1:old', 1, CURRENT_TIMESTAMP, 'node:a')`,
	} {
		if _, err := database.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	shared := &Store{driver: "pgx", serverWriteDB: database, serverReadDB: database}
	snapshot, err := shared.LoadSharedSecretSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Version != 1 || snapshot.Values["server.token"].Value != "enc:v1:old" {
		t.Fatalf("initial snapshot = %#v", snapshot)
	}
	if err := shared.WriteSharedSecretChanges(ctx, snapshot, map[string]string{"server.token": "enc:v1:new"}, nil, "node:b"); err != nil {
		t.Fatal(err)
	}
	updated, err := shared.LoadSharedSecretSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Version != 2 || updated.Values["server.token"].Value != "enc:v1:new" || updated.Values["server.token"].Version != 2 || updated.Values["server.token"].UpdatedBy != "node:b" {
		t.Fatalf("updated snapshot = %#v", updated)
	}
	if err := shared.WriteSharedSecretChanges(ctx, snapshot, map[string]string{"server.token": "enc:v1:stale"}, nil, "node:a"); !errors.Is(err, ErrSecretConflict) {
		t.Fatalf("stale write error = %v, want ErrSecretConflict", err)
	}
	if err := shared.WriteSharedSecretChanges(ctx, updated, nil, []string{"server.token"}, "node:b"); err != nil {
		t.Fatal(err)
	}
	deleted, err := shared.LoadSharedSecretSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if deleted.Version != 3 || len(deleted.Values) != 0 {
		t.Fatalf("deleted snapshot = %#v", deleted)
	}
}

func TestRotateClusterSecretsAtomicallyWrapsPreviousKeyAndPublishesHandoff(t *testing.T) {
	ctx := context.Background()
	database, err := openDatabase(ctx, "sqlite", sqliteDataSource(filepath.Join(t.TempDir(), "remote.db"), false), &dbMetricObserver{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	for _, statement := range []string{
		`CREATE TABLE srv_secrets ("key" TEXT PRIMARY KEY, value_enc TEXT NOT NULL, version INTEGER NOT NULL, updated_at TEXT NOT NULL, updated_by TEXT NOT NULL)`,
		`CREATE TABLE srv_secrets_meta (id INTEGER PRIMARY KEY, version INTEGER NOT NULL, updated_at TEXT NOT NULL)`,
		`INSERT INTO srv_secrets_meta (id, version, updated_at) VALUES (1, 1, CURRENT_TIMESTAMP)`,
		`INSERT INTO srv_secrets ("key", value_enc, version, updated_at, updated_by) VALUES ('server.token', 'enc:v1:old', 1, CURRENT_TIMESTAMP, 'node:a')`,
		`CREATE TABLE srv_app_secrets (name TEXT PRIMARY KEY, value TEXT NOT NULL, version INTEGER NOT NULL, updated_at TEXT NOT NULL)`,
		`CREATE TABLE srv_cluster_locks (lock_key TEXT PRIMARY KEY, owner TEXT NOT NULL, acquired_at TEXT NOT NULL)`,
		`CREATE TABLE srv_cluster_nodes (id TEXT PRIMARY KEY, status TEXT NOT NULL, last_heartbeat TEXT NOT NULL, server_security_encryption_key_version INTEGER NOT NULL)`,
	} {
		if _, err := database.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	shared := &Store{driver: "pgx", serverWriteDB: database, serverReadDB: database}
	expected, err := shared.LoadSharedSecretSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	wrapped := "enc:v1:" + base64.StdEncoding.EncodeToString(make([]byte, 40))
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	err = shared.RotateClusterSecrets(ctx, expected, map[string]string{"server.token": "enc:v1:new"}, wrapped, wrapped, 2, "admin:1", "planned cluster key rotation", "192.0.2.8", "node:a", now)
	if err != nil {
		t.Fatal(err)
	}
	updated, err := shared.LoadSharedSecretSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Version != 2 || updated.Values["server.token"].Value != "enc:v1:new" || updated.Values["server.security.encryption_key_rotation"].Value != wrapped || updated.Values["server.security.encryption_key_rotation"].Version != 2 {
		t.Fatalf("rotated cluster secret snapshot = %#v", updated)
	}
	previous, err := shared.AppSecret(ctx, "encryption_key_previous")
	if err != nil || previous.Value != wrapped {
		t.Fatalf("wrapped previous key row = %+v, err=%v", previous, err)
	}
	if _, err := shared.AppSecret(ctx, "encryption_key_rotation_audit"); err != nil {
		t.Fatalf("rotation audit intent missing: %v", err)
	}
}

func TestEncryptionKeyRotationQuorumRequiresHealthyMajority(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	database, err := openDatabase(ctx, "sqlite", sqliteDataSource(filepath.Join(t.TempDir(), "remote.db"), false), &dbMetricObserver{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	if _, err := database.ExecContext(ctx, `CREATE TABLE srv_cluster_nodes (id TEXT PRIMARY KEY, status TEXT NOT NULL, last_heartbeat TIMESTAMP NOT NULL, server_security_encryption_key_version INTEGER NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"node-b", "node-c"} {
		if _, err := database.ExecContext(ctx, `INSERT INTO srv_cluster_nodes (id, status, last_heartbeat, server_security_encryption_key_version) VALUES (?, ?, ?, ?)`, id, "degraded", now.Add(-30*time.Second), 1); err != nil {
			t.Fatal(err)
		}
	}
	shared := &Store{driver: "pgx", serverWriteDB: database, serverReadDB: database}
	check := func() error {
		return shared.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
			return shared.verifyEncryptionKeyRotationQuorum(ctx, tx, "node-a", 1, now)
		})
	}
	if err := check(); !errors.Is(err, ErrRotationNoQuorum) {
		t.Fatalf("quorum result with two degraded peers = %v, want ErrRotationNoQuorum", err)
	}
	if _, err := database.ExecContext(ctx, `UPDATE srv_cluster_nodes SET status = ?, last_heartbeat = ? WHERE id = ?`, "healthy", now, "node-b"); err != nil {
		t.Fatal(err)
	}
	if err := check(); err != nil {
		t.Fatalf("quorum result with a healthy majority = %v", err)
	}
}

func TestClusterKeyHandoffRetiresOnlyAfterLiveNodeHeartbeatsAcknowledge(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	database, err := openDatabase(ctx, "sqlite", sqliteDataSource(filepath.Join(t.TempDir(), "remote.db"), false), &dbMetricObserver{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	for _, statement := range []string{
		`CREATE TABLE srv_secrets ("key" TEXT PRIMARY KEY, value_enc TEXT NOT NULL, version INTEGER NOT NULL, updated_at TEXT NOT NULL, updated_by TEXT NOT NULL)`,
		`CREATE TABLE srv_secrets_meta (id INTEGER PRIMARY KEY, version INTEGER NOT NULL, updated_at TEXT NOT NULL)`,
		`INSERT INTO srv_secrets_meta (id, version, updated_at) VALUES (1, 1, CURRENT_TIMESTAMP)`,
		`INSERT INTO srv_secrets ("key", value_enc, version, updated_at, updated_by) VALUES ('server.security.encryption_key_rotation', 'enc:v1:opaque', 2, CURRENT_TIMESTAMP, 'node-a')`,
		`CREATE TABLE srv_cluster_nodes (id TEXT PRIMARY KEY, display_name TEXT NOT NULL, hostname TEXT NOT NULL, ip_address TEXT NOT NULL, public_url TEXT NOT NULL, version TEXT NOT NULL, commit_hash TEXT NOT NULL, status TEXT NOT NULL, last_heartbeat TIMESTAMP NOT NULL, joined_at TIMESTAMP NOT NULL, system_info TEXT NOT NULL, server_security_encryption_key_version INTEGER NOT NULL)`,
	} {
		if _, err := database.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	shared := &Store{driver: "pgx", serverWriteDB: database, serverReadDB: database}
	if _, err := database.ExecContext(ctx, `INSERT INTO srv_cluster_nodes (id, display_name, hostname, ip_address, public_url, version, commit_hash, status, last_heartbeat, joined_at, system_info, server_security_encryption_key_version) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, "node-stale", "stale", "stale.example.test", "", "", "1.0.0", "", "healthy", now.Add(-2*time.Minute), now.Add(-time.Hour), `{}`, 2); err != nil {
		t.Fatal(err)
	}
	if degraded, err := shared.HasDegradedClusterNode(ctx); err != nil || !degraded {
		t.Fatalf("derived degraded node status = %v, %v", degraded, err)
	}
	for _, node := range []ClusterNode{
		{ID: "node-a", Hostname: "a.example.test", EncryptionKeyVersion: 2},
		{ID: "node-b", Hostname: "b.example.test", EncryptionKeyVersion: 1},
		{ID: "node-old", Hostname: "old.example.test", EncryptionKeyVersion: 1, Status: "offline", LastHeartbeat: now.Add(-6 * time.Minute)},
	} {
		if err := shared.RefreshClusterNodeHeartbeat(ctx, node, now); err != nil {
			t.Fatal(err)
		}
	}
	if retired, err := shared.RetireClusterEncryptionKeyHandoff(ctx, now); err != nil || retired {
		t.Fatalf("handoff retirement before live peer acknowledgement = %v, %v", retired, err)
	}
	if err := shared.RefreshClusterNodeHeartbeat(ctx, ClusterNode{ID: "node-b", Hostname: "b.example.test", EncryptionKeyVersion: 2}, now.Add(30*time.Second)); err != nil {
		t.Fatal(err)
	}
	if retired, err := shared.RetireClusterEncryptionKeyHandoff(ctx, now.Add(30*time.Second)); err != nil || !retired {
		t.Fatalf("handoff retirement after live peer acknowledgement = %v, %v", retired, err)
	}
	snapshot, err := shared.LoadSharedSecretSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := snapshot.Values["server.security.encryption_key_rotation"]; exists {
		t.Fatal("acknowledged cluster key handoff remains in shared secrets")
	}
}
