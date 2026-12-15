package store

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"
)

func TestUserDataRequestLifecycleIsOwnerScopedAndSingleActiveExport(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	now := time.Now().UTC()
	request := UserDataRequest{ID: "export-1", UserID: "user-a", Kind: "export", CapabilityHash: "", CreatedAt: now, UpdatedAt: now}
	if err := database.CreateUserDataRequest(ctx, request); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateUserDataRequest(ctx, UserDataRequest{ID: "export-2", UserID: "user-a", Kind: "export", CreatedAt: now, UpdatedAt: now}); !errors.Is(err, ErrUserDataRequestActive) {
		t.Fatalf("second active export error = %v, want ErrUserDataRequestActive", err)
	}
	if _, err := database.UserDataRequest(ctx, "export-1", "user-b"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("cross-owner lookup error = %v, want sql.ErrNoRows", err)
	}
	claimed, err := database.ClaimUserDataRequest(ctx, "export-1", "export", now)
	if err != nil || claimed.State != "processing" {
		t.Fatalf("claimed request = %#v, error = %v", claimed, err)
	}
	if err := database.FinishUserDataRequest(ctx, "export-1", "ready", "", "/private/export", 42, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	stored, err := database.UserDataRequest(ctx, "export-1", "user-a")
	if err != nil || stored.State != "ready" || stored.FileSize != 42 {
		t.Fatalf("finished request = %#v, error = %v", stored, err)
	}
}

func TestUserDataRequestDeletionCooldownAndCancellation(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	now := time.Now().UTC()
	request := UserDataRequest{ID: "delete-1", UserID: "user-a", Kind: "delete", CapabilityHash: "capability-hash", CreatedAt: now, UpdatedAt: now, CooldownUntil: sql.NullTime{Time: now.Add(24 * time.Hour), Valid: true}}
	if err := database.CreateUserDataRequest(ctx, request); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ClaimUserDataRequest(ctx, "delete-1", "delete", now.Add(23*time.Hour)); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("early claim error = %v, want sql.ErrNoRows", err)
	}
	if err := database.CancelUserDataDeletion(ctx, "delete-1", "user-a", now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	stored, err := database.UserDataRequest(ctx, "delete-1", "user-a")
	if err != nil || stored.State != "cancelled" || stored.CapabilityHash != "" {
		t.Fatalf("cancelled request = %#v, error = %v", stored, err)
	}
}

func TestUserDataDeletionRefusesUncoordinatedSeparateStoreRows(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := database.CreateUser(ctx, User{Username: "separate-store-user", Email: "separate-store@example.test", PasswordHash: "hash", Verified: true}); err != nil {
		t.Fatal(err)
	}
	user, err := database.UserByUsername(ctx, "separate-store-user")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	request := UserDataRequest{ID: "delete-separate-store", UserID: user.ID, Kind: "delete", CreatedAt: now, UpdatedAt: now, CooldownUntil: sql.NullTime{Time: now.Add(-time.Second), Valid: true}}
	if err := database.CreateUserDataRequest(ctx, request); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ClaimUserDataRequest(ctx, request.ID, "delete", now); err != nil {
		t.Fatal(err)
	}
	if err := database.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		_, err := tx.ExecContext(ctx, database.Bind(`INSERT INTO articles (message_id, body_path, origin, author_user_id) VALUES (?, ?, 'test', ?)`), "<owned@example.test>", "body.eml", user.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteUserDataDeletion(ctx, request.ID, user.ID, now); !errors.Is(err, ErrUserDataDeletionRequiresSharedDatabase) {
		t.Fatalf("deletion error = %v, want cross-store transaction error", err)
	}
	if _, err := database.UserByID(ctx, user.ID); err != nil {
		t.Fatalf("account was removed despite incomplete cross-store cleanup: %v", err)
	}
	var count int
	if err := database.serverRead().QueryRowContext(ctx, `SELECT COUNT(*) FROM articles WHERE author_user_id = ?`, user.ID).Scan(&count); err != nil || count != 1 {
		t.Fatalf("authored article count = %d, error = %v; want 1", count, err)
	}
}

func TestUserDataDeletionRemovesDiscoveredOwnedRowsOnly(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := database.CreateUser(ctx, User{Username: "discovered-delete-user", Email: "discovered-delete@example.test", PasswordHash: "hash", Verified: true}); err != nil {
		t.Fatal(err)
	}
	user, err := database.UserByUsername(ctx, "discovered-delete-user")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	request := UserDataRequest{ID: "delete-discovered-rows", UserID: user.ID, Kind: "delete", CreatedAt: now, UpdatedAt: now, CooldownUntil: sql.NullTime{Time: now.Add(-time.Second), Valid: true}}
	if err := database.CreateUserDataRequest(ctx, request); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ClaimUserDataRequest(ctx, request.ID, "delete", now); err != nil {
		t.Fatal(err)
	}
	if err := database.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		if _, err := tx.ExecContext(ctx, `CREATE TABLE user_owned_extension (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, value TEXT NOT NULL)`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO user_owned_extension VALUES ('owned', ?, 'private to owner')`, user.ID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO user_owned_extension VALUES ('other', 'other-user', 'other data')`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteUserDataDeletion(ctx, request.ID, user.ID, now); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := database.usersRead().QueryRowContext(ctx, `SELECT COUNT(*) FROM user_owned_extension`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("remaining extension rows = %d, error = %v; want only the unrelated row", count, err)
	}
	var owner string
	if err := database.usersRead().QueryRowContext(ctx, `SELECT user_id FROM user_owned_extension WHERE id = 'other'`).Scan(&owner); err != nil || owner != "other-user" {
		t.Fatalf("unrelated owner = %q, error = %v", owner, err)
	}
	completed, err := database.UserDataRequestByID(ctx, request.ID)
	if err != nil || completed.State != "completed" {
		t.Fatalf("deletion request = %#v, error = %v", completed, err)
	}
}

func TestCleanupUserDataRequestsExpiresExportsThenRemovesMetadata(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	request := UserDataRequest{ID: "export-expiry", UserID: "user-a", Kind: "export", CreatedAt: now.Add(-8 * 24 * time.Hour), UpdatedAt: now.Add(-8 * 24 * time.Hour)}
	if err := database.CreateUserDataRequest(ctx, request); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ClaimUserDataRequest(ctx, request.ID, "export", now.Add(-8*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	filePath := "/data/privacy/exports/export-expiry.enc"
	if err := database.FinishUserDataRequest(ctx, request.ID, "ready", "", filePath, 12, now.Add(-8*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	paths, err := database.CleanupUserDataRequests(ctx, now)
	if err != nil || len(paths) != 1 || paths[0] != filePath {
		t.Fatalf("expired export paths = %v, error = %v", paths, err)
	}
	stored, err := database.UserDataRequest(ctx, request.ID, request.UserID)
	if err != nil || stored.State != "expired" || stored.FilePath != filePath || stored.FileSize != 0 || !stored.TerminalAt.Valid {
		t.Fatalf("expired request = %#v, error = %v", stored, err)
	}
	if err := database.ClearExpiredUserDataExportPath(ctx, filePath); err != nil {
		t.Fatal(err)
	}
	if _, err := database.CleanupUserDataRequests(ctx, now.Add(31*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := database.UserDataRequest(ctx, request.ID, request.UserID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("request after metadata retention = %v, want sql.ErrNoRows", err)
	}
}

func TestUserDataRequestRetriesStopAfterThreeAttempts(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	start := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	request := UserDataRequest{ID: "retry-export", UserID: "user-a", Kind: "export", CreatedAt: start, UpdatedAt: start}
	if err := database.CreateUserDataRequest(ctx, request); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ClaimUserDataRequest(ctx, request.ID, "export", start); err != nil {
		t.Fatal(err)
	}
	claimed, err := database.ClaimUserDataRequest(ctx, "missing", "export", start)
	if !errors.Is(err, sql.ErrNoRows) || claimed.ID != "" {
		t.Fatalf("missing request claim = %#v, error = %v", claimed, err)
	}
	claimed, err = database.UserDataRequestByID(ctx, request.ID)
	if err != nil {
		t.Fatal(err)
	}
	if claimed.Attempts != 1 || !claimed.ClaimedAt.Valid || claimed.ClaimedBy == "" {
		t.Fatalf("claim metadata = %#v", claimed)
	}
	if err := database.RetryUserDataRequest(ctx, request.ID, "EXPORT_STORAGE_FAILED", start, false); err != nil {
		t.Fatal(err)
	}
	queued, err := database.QueuedUserDataRequests(ctx, start.Add(59*time.Second), 25)
	if err != nil || len(queued) != 0 {
		t.Fatalf("early retry queue = %v, error = %v", queued, err)
	}
	if _, err := database.ClaimUserDataRequest(ctx, request.ID, "export", start.Add(59*time.Second)); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("retry claim before backoff error = %v, want sql.ErrNoRows", err)
	}
	queued, err = database.QueuedUserDataRequests(ctx, start.Add(time.Minute), 25)
	if err != nil || len(queued) != 1 {
		t.Fatalf("due retry queue = %v, error = %v", queued, err)
	}
	if _, err := database.ClaimUserDataRequest(ctx, request.ID, "export", start.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := database.RetryUserDataRequest(ctx, request.ID, "EXPORT_STORAGE_FAILED", start.Add(time.Minute), false); err != nil {
		t.Fatal(err)
	}
	queued, err = database.QueuedUserDataRequests(ctx, start.Add(2*time.Minute), 25)
	if err != nil || len(queued) != 0 {
		t.Fatalf("second early retry queue = %v, error = %v", queued, err)
	}
	if _, err := database.ClaimUserDataRequest(ctx, request.ID, "export", start.Add(3*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := database.RetryUserDataRequest(ctx, request.ID, "EXPORT_STORAGE_FAILED", start.Add(3*time.Minute), false); err != nil {
		t.Fatal(err)
	}
	stored, err := database.UserDataRequest(ctx, request.ID, request.UserID)
	if err != nil || stored.State != "failed" || stored.ErrorCode != "EXPORT_STORAGE_FAILED" || !stored.TerminalAt.Valid {
		t.Fatalf("request after retry window = %#v, error = %v", stored, err)
	}
}

func TestRecoverAbandonedUserDataRequestsRequeuesOrFailsAtAttemptLimit(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	for _, request := range []UserDataRequest{
		{ID: "abandoned-retry", UserID: "user-a", Kind: "export", CreatedAt: now.Add(-time.Hour), UpdatedAt: now.Add(-time.Hour)},
		{ID: "abandoned-terminal", UserID: "user-b", Kind: "delete", CreatedAt: now.Add(-time.Hour), UpdatedAt: now.Add(-time.Hour)},
	} {
		if err := database.CreateUserDataRequest(ctx, request); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := database.ClaimUserDataRequest(ctx, "abandoned-retry", "export", now.Add(-20*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ClaimUserDataRequest(ctx, "abandoned-terminal", "delete", now.Add(-20*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := database.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		_, err := tx.ExecContext(ctx, `UPDATE user_data_requests SET attempts = 3 WHERE id = 'abandoned-terminal'`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	failed, err := database.RecoverAbandonedUserDataRequests(ctx, now)
	if err != nil || len(failed) != 1 || failed[0].ID != "abandoned-terminal" {
		t.Fatalf("terminal abandoned requests = %#v, error = %v", failed, err)
	}
	retried, err := database.UserDataRequestByID(ctx, "abandoned-retry")
	if err != nil || retried.State != "queued" || retried.ErrorCode != "worker_lost" || retried.Attempts != 1 || retried.ClaimedAt.Valid || retried.ClaimedBy != "" || !retried.NextAttemptAt.Valid || !retried.NextAttemptAt.Time.Equal(now) {
		t.Fatalf("recovered request = %#v, error = %v", retried, err)
	}
	terminal, err := database.UserDataRequestByID(ctx, "abandoned-terminal")
	if err != nil || terminal.State != "failed" || terminal.ErrorCode != "worker_lost" || !terminal.TerminalAt.Valid || !terminal.CapabilityEnds.Valid {
		t.Fatalf("terminal request = %#v, error = %v", terminal, err)
	}
}

func TestUserReauthenticationProofIsSingleUseAndSessionBound(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	now := time.Now().UTC()
	if err := database.SaveUserReauthProof(ctx, "user-a", "session-a", now.Add(15*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if consumed, err := database.ConsumeUserReauthProof(ctx, "user-a", "session-b", now); err != nil || consumed {
		t.Fatalf("different session consumed proof = %t, error = %v", consumed, err)
	}
	if consumed, err := database.ConsumeUserReauthProof(ctx, "user-a", "session-a", now); err != nil || !consumed {
		t.Fatalf("matching session consumed proof = %t, error = %v", consumed, err)
	}
	if consumed, err := database.ConsumeUserReauthProof(ctx, "user-a", "session-a", now); err != nil || consumed {
		t.Fatalf("replayed proof consumed = %t, error = %v", consumed, err)
	}
}
