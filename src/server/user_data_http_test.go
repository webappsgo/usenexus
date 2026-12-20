package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestUserDataExportPageRendersNoJavaScriptForms(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := database.CreateUser(ctx, store.User{Username: "privacy-page", Email: "privacy-page@example.test", PasswordHash: "hash", Verified: true}); err != nil {
		t.Fatal(err)
	}
	user, err := database.UserByUsername(ctx, "privacy-page")
	if err != nil {
		t.Fatal(err)
	}
	const sessionToken = "privacy-page-session"
	csrfToken := signedTestCSRF(t, database)
	if err := database.CreateUserSession(ctx, store.UserSession{TokenHash: service.HashToken(sessionToken), CSRFHash: service.HashToken(csrfToken), UserID: user.ID, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	request := negotiatedTestRequest(http.MethodGet, "/users/data/export", nil)
	request.AddCookie(&http.Cookie{Name: userSessionCookie, Value: sessionToken})
	request.AddCookie(&http.Cookie{Name: userCSRFCookie, Value: csrfToken})
	response := httptest.NewRecorder()
	app.userDataExportPage(response, request)
	body := response.Body.String()
	for _, expected := range []string{`<form method="post" action="/users/data/export">`, `name="request_type" value="export"`, `name="request_type" value="delete"`, `name="csrf_token"`, `name="password"`, `action="/users/data/delete"`, `id="toast-container"`, `data-toast-duration="3"`, `data-toast-warning-duration="5"`} {
		if !strings.Contains(body, expected) {
			t.Errorf("server-rendered page missing %q", expected)
		}
	}
	if strings.Contains(body, "data-setup-url") || response.Code != http.StatusOK {
		t.Fatalf("page code = %d or requires JavaScript: %s", response.Code, body)
	}
}

func TestUserDataRequestStatusIsAuthenticatedAndOwnerScoped(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	for _, username := range []string{"status-owner", "status-outsider"} {
		if err := database.CreateUser(ctx, store.User{Username: username, Email: username + "@example.test", PasswordHash: "hash", Verified: true}); err != nil {
			t.Fatal(err)
		}
	}
	owner, err := database.UserByUsername(ctx, "status-owner")
	if err != nil {
		t.Fatal(err)
	}
	outsider, err := database.UserByUsername(ctx, "status-outsider")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	const requestID = "status-owner-export"
	if err := database.CreateUserDataRequest(ctx, store.UserDataRequest{ID: requestID, UserID: owner.ID, Kind: "export", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	for _, user := range []store.User{owner, outsider} {
		token := "status-session-" + user.ID
		if err := database.CreateUserSession(ctx, store.UserSession{TokenHash: service.HashToken(token), CSRFHash: service.HashToken("csrf"), UserID: user.ID, ExpiresAt: now.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	for _, test := range []struct {
		name     string
		user     store.User
		wantCode int
		wantText string
	}{
		{name: "owner sees status", user: owner, wantCode: http.StatusOK, wantText: "export request:"},
		{name: "other user cannot see status", user: outsider, wantCode: http.StatusNotFound},
		{name: "anonymous redirected", wantCode: http.StatusSeeOther},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/users/data/requests/"+requestID, nil)
			if test.user.ID != "" {
				request.AddCookie(&http.Cookie{Name: userSessionCookie, Value: "status-session-" + test.user.ID})
			}
			response := httptest.NewRecorder()
			app.userDataRequestStatus(response, request)
			if response.Code != test.wantCode || (test.wantText != "" && !strings.Contains(response.Body.String(), test.wantText)) {
				t.Fatalf("status=%d body=%s; want status %d containing %q", response.Code, response.Body.String(), test.wantCode, test.wantText)
			}
		})
	}
}

func TestUserDataDeleteCancelRequiresReauthenticationAndCancelsBeforeDeadline(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	const password = "cancel deletion password"
	passwordHash, err := service.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CreateUser(ctx, store.User{Username: "cancel-delete", Email: "cancel-delete@example.test", PasswordHash: passwordHash, Verified: true}); err != nil {
		t.Fatal(err)
	}
	user, err := database.UserByUsername(ctx, "cancel-delete")
	if err != nil {
		t.Fatal(err)
	}
	const sessionToken = "cancel-delete-session"
	csrfToken := signedTestCSRF(t, database)
	now := time.Now().UTC()
	if err := database.CreateUserSession(ctx, store.UserSession{TokenHash: service.HashToken(sessionToken), CSRFHash: service.HashToken(csrfToken), UserID: user.ID, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	const requestID = "cancel-delete-request"
	if err := database.CreateUserDataRequest(ctx, store.UserDataRequest{ID: requestID, UserID: user.ID, Kind: "delete", CooldownUntil: sql.NullTime{Time: now.Add(time.Hour), Valid: true}, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	post := func(candidatePassword string) *httptest.ResponseRecorder {
		form := url.Values{"csrf_token": {csrfToken}, "password": {candidatePassword}}
		request := httptest.NewRequest(http.MethodPost, "/users/data/delete/"+requestID+"/cancel", strings.NewReader(form.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(&http.Cookie{Name: userSessionCookie, Value: sessionToken})
		request.AddCookie(&http.Cookie{Name: userCSRFCookie, Value: csrfToken})
		request.SetPathValue("request_id", requestID)
		response := httptest.NewRecorder()
		app.userDataDeleteCancel(response, request)
		return response
	}
	if response := post("wrong password"); response.Code != http.StatusUnauthorized {
		t.Fatalf("invalid reauthentication status=%d body=%s", response.Code, response.Body.String())
	}
	if response := post(password); response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/users/data/export" {
		t.Fatalf("cancellation status=%d location=%q body=%s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	request, err := database.UserDataRequest(ctx, requestID, user.ID)
	if err != nil || request.State != "cancelled" {
		t.Fatalf("deletion request after cancellation=%#v error=%v", request, err)
	}
}

func TestProcessUserDataExportEncryptsFileAndOmitsCredentials(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := database.CreateUser(ctx, store.User{Username: "privacy-export", Email: "privacy-export@example.test", PasswordHash: "private-password-hash", Verified: true}); err != nil {
		t.Fatal(err)
	}
	user, err := database.UserByUsername(ctx, "privacy-export")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	requestID := uuid.NewString()
	if err := database.CreateUserDataRequest(ctx, store.UserDataRequest{ID: requestID, UserID: user.ID, Kind: "export", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	dataDir := t.TempDir()
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", []byte("12345678901234567890123456789012"))
	app.DataDir = dataDir
	request := httptest.NewRequest(http.MethodPost, "/worker", nil)
	if err := app.ProcessUserDataExport(request, requestID); err != nil {
		t.Fatal(err)
	}
	stored, err := database.UserDataRequest(ctx, requestID, user.ID)
	if err != nil || stored.State != "ready" || !stored.ReadyAt.Valid || stored.FileSize < 1 {
		t.Fatalf("export state = %#v, error = %v", stored, err)
	}
	info, err := os.Stat(stored.FilePath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 || filepath.Dir(stored.FilePath) != filepath.Join(dataDir, "privacy", "exports") {
		t.Fatalf("export file mode/path = %04o %s", info.Mode().Perm(), stored.FilePath)
	}
	ciphertext, err := os.ReadFile(stored.FilePath)
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := service.DecryptSecret(app.installationKey, ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(plaintext), "private-password-hash") || strings.Contains(string(plaintext), "api_token_hash") || !strings.Contains(string(plaintext), `"format":1`) {
		t.Fatalf("export payload contains credentials or lacks format marker: %s", plaintext)
	}
}

func TestUserDataExportCleanupExpiresMetadataAndConfinesFileRemoval(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := database.CreateUser(ctx, store.User{Username: "privacy-cleanup", Email: "privacy-cleanup@example.test", PasswordHash: "hash", Verified: true}); err != nil {
		t.Fatal(err)
	}
	user, err := database.UserByUsername(ctx, "privacy-cleanup")
	if err != nil {
		t.Fatal(err)
	}
	dataDir := t.TempDir()
	exportDir := filepath.Join(dataDir, "privacy", "exports")
	if err := os.MkdirAll(exportDir, 0700); err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	app.DataDir = dataDir
	now := time.Now().UTC()
	makeReadyExport := func(id, path string, readyAt time.Time) {
		t.Helper()
		if err := database.CreateUserDataRequest(ctx, store.UserDataRequest{ID: id, UserID: user.ID, Kind: "export", CreatedAt: now.Add(-40 * 24 * time.Hour), UpdatedAt: now.Add(-40 * 24 * time.Hour)}); err != nil {
			t.Fatal(err)
		}
		if _, err := database.ClaimUserDataRequest(ctx, id, "export", now); err != nil {
			t.Fatal(err)
		}
		if err := database.FinishUserDataRequest(ctx, id, "ready", "", path, 8, readyAt); err != nil {
			t.Fatal(err)
		}
	}
	expiredPath := filepath.Join(exportDir, "expired.enc")
	if err := os.WriteFile(expiredPath, []byte("ciphertext"), 0600); err != nil {
		t.Fatal(err)
	}
	makeReadyExport("expired-export", expiredPath, now.Add(-8*24*time.Hour))
	if err := database.CreateUserDataRequest(ctx, store.UserDataRequest{ID: "old-terminal-export", UserID: user.ID, Kind: "export", CreatedAt: now.Add(-40 * 24 * time.Hour), UpdatedAt: now.Add(-40 * 24 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ClaimUserDataRequest(ctx, "old-terminal-export", "export", now); err != nil {
		t.Fatal(err)
	}
	if err := database.FinishUserDataRequest(ctx, "old-terminal-export", "failed", "EXPORT_FAILED", "", 0, now.Add(-31*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := app.cleanupUserDataRequests(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(expiredPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expired export file remains, stat error=%v", err)
	}
	expired, err := database.UserDataRequest(ctx, "expired-export", user.ID)
	if err != nil || expired.State != "expired" || expired.FilePath != "" {
		t.Fatalf("expired export metadata=%#v error=%v", expired, err)
	}
	if _, err := database.UserDataRequest(ctx, "old-terminal-export", user.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("old terminal request was retained, error=%v", err)
	}
	ownedPath := filepath.Join(exportDir, "owned.enc")
	if err := os.WriteFile(ownedPath, []byte("ciphertext"), 0600); err != nil {
		t.Fatal(err)
	}
	makeReadyExport("owned-export", ownedPath, now)
	if err := app.removeUserDataExportFiles(ctx, user.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(ownedPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("owned export file remains, stat error=%v", err)
	}
	externalDir := t.TempDir()
	externalPath := filepath.Join(externalDir, "outside.enc")
	if err := os.WriteFile(externalPath, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	makeReadyExport("external-export", externalPath, now)
	if err := app.removeUserDataExportFiles(ctx, user.ID); err == nil {
		t.Fatal("export removal accepted a path outside the private export directory")
	}
	if _, err := os.Stat(externalPath); err != nil {
		t.Fatalf("external file was removed: %v", err)
	}
}

func TestUserDataRequestRetryLifecycleAndUnsupportedKinds(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := database.CreateUser(ctx, store.User{Username: "privacy-retry", Email: "privacy-retry@example.test", PasswordHash: "hash", Verified: true}); err != nil {
		t.Fatal(err)
	}
	user, err := database.UserByUsername(ctx, "privacy-retry")
	if err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	now := time.Now().UTC()
	const retryID = "privacy-retry-request"
	if err := database.CreateUserDataRequest(ctx, store.UserDataRequest{ID: retryID, UserID: user.ID, Kind: "export", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	for attempt := 1; attempt <= 3; attempt++ {
		if _, err := database.ClaimUserDataRequest(ctx, retryID, "export", now.Add(time.Duration(attempt)*time.Hour)); err != nil {
			t.Fatalf("claim attempt %d: %v", attempt, err)
		}
		if err := app.retryUserDataRequest(ctx, retryID, "EXPORT_GENERATION_FAILED", errors.New("private failure detail")); err != nil {
			t.Fatalf("retry attempt %d: %v", attempt, err)
		}
		request, err := database.UserDataRequest(ctx, retryID, user.ID)
		if err != nil {
			t.Fatal(err)
		}
		if attempt < 3 && (request.State != "queued" || request.ErrorCode != "EXPORT_GENERATION_FAILED" || !request.NextAttemptAt.Valid) {
			t.Fatalf("retry attempt %d state=%#v", attempt, request)
		}
		if attempt == 3 && (request.State != "failed" || request.ErrorCode != "EXPORT_GENERATION_FAILED" || !request.TerminalAt.Valid) {
			t.Fatalf("terminal retry state=%#v", request)
		}
	}
	const unsupportedID = "privacy-unsupported-request"
	if err := database.CreateUserDataRequest(ctx, store.UserDataRequest{ID: unsupportedID, UserID: user.ID, Kind: "unsupported", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := app.processUserDataRequests(ctx); err == nil || !strings.Contains(err.Error(), "unsupported user data request kind") {
		t.Fatalf("unsupported request processing error=%v", err)
	}
}

func TestBuildUserDataExportDiscoversOwnedRowsAcrossDatabaseOwners(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := database.CreateUser(ctx, store.User{Username: "privacy-discovery", Email: "privacy-discovery@example.test", PasswordHash: "hash", Verified: true}); err != nil {
		t.Fatal(err)
	}
	user, err := database.UserByUsername(ctx, "privacy-discovery")
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct {
		owner store.DatabaseOwner
		sql   string
	}{
		{owner: store.UsersOwner, sql: `CREATE TABLE user_export_extension (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, value TEXT NOT NULL, secret_token TEXT NOT NULL, file_path TEXT NOT NULL)`},
		{owner: store.ServerOwner, sql: `CREATE TABLE server_export_extension (id TEXT PRIMARY KEY, owner_type TEXT NOT NULL, owner_id TEXT NOT NULL, value TEXT NOT NULL)`},
	} {
		if err := database.Write(ctx, item.owner, func(ctx context.Context, tx store.WriteTx) error {
			if _, err := tx.ExecContext(ctx, item.sql); err != nil {
				return err
			}
			if item.owner == store.UsersOwner {
				if _, err := tx.ExecContext(ctx, `INSERT INTO user_export_extension VALUES ('owned', ?, 'my value', 'do-not-export', '/private/path')`, user.ID); err != nil {
					return err
				}
				_, err := tx.ExecContext(ctx, `INSERT INTO user_export_extension VALUES ('other', 'other-user', 'other value', 'other-secret', '/other/path')`)
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO server_export_extension VALUES ('owned', 'user', ?, 'server value')`, user.ID); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, `INSERT INTO server_export_extension VALUES ('other', 'user', 'other-user', 'other value')`)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	export, err := app.buildUserDataExport(ctx, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	owned, ok := export["owned_resources"].(map[string][]map[string]any)
	if !ok {
		t.Fatalf("owned resources type = %T", export["owned_resources"])
	}
	usersRows := owned["users.user_export_extension"]
	if len(usersRows) != 1 || usersRows[0]["id"] != "owned" || usersRows[0]["value"] != "my value" {
		t.Fatalf("user-owned discovered rows = %#v", usersRows)
	}
	if _, exists := usersRows[0]["secret_token"]; exists {
		t.Fatal("user export exposed a token field")
	}
	if _, exists := usersRows[0]["file_path"]; exists {
		t.Fatal("user export exposed a filesystem path")
	}
	serverRows := owned["server.server_export_extension"]
	if len(serverRows) != 1 || serverRows[0]["id"] != "owned" {
		t.Fatalf("server-owned discovered rows = %#v", serverRows)
	}
}

func TestPasskeyOnlyUserCanUseRecoveryKeyForNoJavaScriptDataRequest(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	password := "correct horse battery staple"
	passwordHash, err := service.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CreateUser(ctx, store.User{Username: "passkey-export", Email: "passkey-export@example.test", PasswordHash: passwordHash, Verified: true}); err != nil {
		t.Fatal(err)
	}
	user, err := database.UserByUsername(ctx, "passkey-export")
	if err != nil {
		t.Fatal(err)
	}
	code := "A1B2-C3D4-E5F6-G7H8"
	record := store.PasskeyRecord{ID: "credential-passkey-export", Name: "Security key", PublicKey: "cHVibGlj", CredentialData: []byte(`{"id":"credential-passkey-export"}`), RPID: "example.test"}
	if err := database.EnableUserPasskey(ctx, user.ID, record, []string{service.HashToken(code)}); err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", []byte("12345678901234567890123456789012"))
	form := url.Values{"password": {password}, "second_factor": {code}}
	request := httptest.NewRequest(http.MethodPost, "/users/data/export", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: app.userSessionCookieName(), Value: "session-token"})
	if !app.verifyUserDataProof(request, user) {
		t.Fatal("passkey-only user recovery key was rejected")
	}
	if app.verifyUserDataProof(request, user) {
		t.Fatal("recovery key was accepted more than once")
	}
}

func TestUserDataReauthenticationDoesNotReadCredentialsFromQuery(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	const password = "correct horse battery staple"
	passwordHash, err := service.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CreateUser(ctx, store.User{Username: "query-proof", Email: "query-proof@example.test", PasswordHash: passwordHash, Verified: true}); err != nil {
		t.Fatal(err)
	}
	user, err := database.UserByUsername(ctx, "query-proof")
	if err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	request := httptest.NewRequest(http.MethodPost, "/users/data/export?password="+url.QueryEscape(password), nil)
	request.AddCookie(&http.Cookie{Name: app.userSessionCookieName(), Value: "query-proof-session"})
	if app.verifyUserDataProof(request, user) {
		t.Fatal("reauthentication accepted a password supplied only in the URL")
	}
}

func TestUserDataStatusCapabilityMustBeSubmittedInPostBody(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	now := time.Now().UTC()
	const requestID = "terminal-delete-request"
	const capability = "one-time-status-capability"
	if err := database.EnsureUserDataRequestSchema(ctx); err != nil {
		t.Fatal(err)
	}
	if err := database.Write(ctx, store.UsersOwner, func(ctx context.Context, tx store.WriteTx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO user_data_requests (id, user_id, kind, state, capability_hash, created_at, updated_at, terminal_at, capability_ends) VALUES (?, ?, 'delete', 'cancelled', ?, ?, ?, ?, ?)`, requestID, "opaque-user", service.HashToken(capability), now, now, now, now.Add(time.Hour))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	csrfToken := signedTestCSRF(t, database)
	statusPath := "/users/data/requests/" + requestID + "/status"
	request := httptest.NewRequest(http.MethodPost, statusPath+"?capability="+url.QueryEscape(capability), strings.NewReader("csrf_token="+csrfToken))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrfToken})
	response := httptest.NewRecorder()
	app.userDataStatusCapabilityPage(response, request)
	if response.Code != http.StatusGone {
		t.Fatalf("query-only capability status=%d body=%s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, statusPath, nil)
	response = httptest.NewRecorder()
	app.userDataStatusCapabilityPage(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `name="capability"`) || strings.Contains(response.Body.String(), capability) {
		t.Fatalf("status form exposes capability or failed to render: status=%d body=%s", response.Code, response.Body.String())
	}
	form := url.Values{"csrf_token": {csrfToken}, "capability": {capability}}
	request = httptest.NewRequest(http.MethodPost, statusPath, strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrfToken})
	response = httptest.NewRecorder()
	app.userDataStatusCapabilityPage(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "account data request is cancelled") {
		t.Fatalf("body capability status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestUserDataAPIsRequireSingleUseReauthenticationAndKeepDeletionCapabilityHashed(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	if err := database.CreateUser(ctx, store.User{Username: "data-api", Email: "data-api@example.test", PasswordHash: "hash", Verified: true}); err != nil {
		t.Fatal(err)
	}
	user, err := database.UserByUsername(ctx, "data-api")
	if err != nil {
		t.Fatal(err)
	}
	const apiToken = "usr_user-data-api-token"
	if err := database.CreateUserAPIToken(ctx, store.UserAPIToken{UserID: user.ID, Name: "test", TokenHash: service.HashToken(apiToken), TokenPrefix: apiToken[:12], Scope: "global"}); err != nil {
		t.Fatal(err)
	}
	const sessionToken = "user-data-api-session"
	const csrfToken = "user-data-api-csrf"
	if err := database.CreateUserSession(ctx, store.UserSession{TokenHash: service.HashToken(sessionToken), CSRFHash: service.HashToken(csrfToken), UserID: user.ID, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", []byte("12345678901234567890123456789012"))
	newRequest := func(path, body string) *http.Request {
		request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("X-CSRF-Token", csrfToken)
		request.Header.Set("Authorization", "Bearer "+apiToken)
		request.AddCookie(&http.Cookie{Name: app.userSessionCookieName(), Value: sessionToken})
		return request
	}
	issueProof := func(request *http.Request) {
		fingerprint := app.userDataSessionFingerprint(request, user.ID)
		if err := database.SaveUserReauthProof(ctx, user.ID, fingerprint, time.Now().Add(15*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	exportRequest := newRequest("/api/v1/users/data/export", "")
	response := httptest.NewRecorder()
	app.userDataExportAPI(response, exportRequest)
	if response.Code != http.StatusUnauthorized || !strings.Contains(response.Body.String(), userDataReauthenticationRequired) {
		t.Fatalf("export without proof status=%d body=%s", response.Code, response.Body.String())
	}
	exportRequest = newRequest("/api/v1/users/data/export", "")
	issueProof(exportRequest)
	response = httptest.NewRecorder()
	app.userDataExportAPI(response, exportRequest)
	if response.Code != http.StatusAccepted {
		t.Fatalf("export request status=%d body=%s", response.Code, response.Body.String())
	}
	var exportResult struct {
		RequestID string `json:"request_id"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &exportResult); err != nil || exportResult.RequestID == "" {
		t.Fatalf("export response = %s, error = %v", response.Body.String(), err)
	}
	if stored, err := database.UserDataRequest(ctx, exportResult.RequestID, user.ID); err != nil || stored.State != "queued" {
		t.Fatalf("stored export request = %#v, error = %v", stored, err)
	}
	deletionRequest := newRequest("/api/v1/users/data/delete", `{"confirm":true}`)
	issueProof(deletionRequest)
	response = httptest.NewRecorder()
	app.userDataDeleteAPI(response, deletionRequest)
	if response.Code != http.StatusAccepted {
		t.Fatalf("deletion request status=%d body=%s", response.Code, response.Body.String())
	}
	var deletionResult struct {
		RequestID  string `json:"request_id"`
		Capability string `json:"status_capability"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &deletionResult); err != nil || deletionResult.RequestID == "" || deletionResult.Capability == "" {
		t.Fatalf("deletion response = %s, error = %v", response.Body.String(), err)
	}
	storedDeletion, err := database.UserDataRequest(ctx, deletionResult.RequestID, user.ID)
	if err != nil || storedDeletion.CapabilityHash != service.HashToken(deletionResult.Capability) {
		t.Fatalf("stored deletion capability = %#v, error = %v", storedDeletion, err)
	}
	cancelRequest := newRequest("/api/v1/users/data/delete/"+deletionResult.RequestID+"/cancel", "")
	cancelRequest.SetPathValue("request_id", deletionResult.RequestID)
	issueProof(cancelRequest)
	response = httptest.NewRecorder()
	app.userDataDeleteCancelAPI(response, cancelRequest)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"state":"cancelled"`) {
		t.Fatalf("deletion cancellation status=%d body=%s", response.Code, response.Body.String())
	}
	storedDeletion, err = database.UserDataRequest(ctx, deletionResult.RequestID, user.ID)
	if err != nil || storedDeletion.State != "cancelled" || storedDeletion.CapabilityHash != "" {
		t.Fatalf("cancelled deletion = %#v, error = %v", storedDeletion, err)
	}
}

func TestUserDataExportDownloadEnforcesOwnerExpiryAndPathBoundary(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	for _, username := range []string{"export-owner", "export-outsider"} {
		if err := database.CreateUser(ctx, store.User{Username: username, Email: username + "@example.test", PasswordHash: "hash", Verified: true}); err != nil {
			t.Fatal(err)
		}
	}
	owner, err := database.UserByUsername(ctx, "export-owner")
	if err != nil {
		t.Fatal(err)
	}
	outsider, err := database.UserByUsername(ctx, "export-outsider")
	if err != nil {
		t.Fatal(err)
	}
	const ownerAPIToken = "usr_export-owner-token"
	const outsiderAPIToken = "usr_export-outsider-token"
	for _, token := range []struct{ value, userID string }{{ownerAPIToken, owner.ID}, {outsiderAPIToken, outsider.ID}} {
		if err := database.CreateUserAPIToken(ctx, store.UserAPIToken{UserID: token.userID, Name: "test", TokenHash: service.HashToken(token.value), TokenPrefix: token.value[:12], Scope: "global"}); err != nil {
			t.Fatal(err)
		}
	}
	const ownerToken = "export-owner-session"
	const outsiderToken = "export-outsider-session"
	for _, session := range []struct{ token, userID string }{{ownerToken, owner.ID}, {outsiderToken, outsider.ID}} {
		if err := database.CreateUserSession(ctx, store.UserSession{TokenHash: service.HashToken(session.token), CSRFHash: service.HashToken("csrf-" + session.userID), UserID: session.userID, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", []byte("12345678901234567890123456789012"))
	app.DataDir = t.TempDir()
	root := filepath.Join(app.DataDir, "privacy", "exports")
	if err := os.MkdirAll(root, 0700); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	readyPath := filepath.Join(root, "ready.enc")
	ciphertext, err := service.EncryptSecret(app.installationKey, []byte(`{"format":1,"profile":{"username":"export-owner"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(readyPath, ciphertext, 0600); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		request   store.UserDataRequest
		filePath  string
		readyTime time.Time
	}{
		{request: store.UserDataRequest{ID: "ready-export", UserID: owner.ID, Kind: "export", CreatedAt: now, UpdatedAt: now}, filePath: readyPath, readyTime: now},
		{request: store.UserDataRequest{ID: "expired-export", UserID: owner.ID, Kind: "export", CreatedAt: now.Add(-8 * 24 * time.Hour), UpdatedAt: now.Add(-8 * 24 * time.Hour)}, filePath: readyPath, readyTime: now.Add(-8 * 24 * time.Hour)},
		{request: store.UserDataRequest{ID: "escaped-export", UserID: owner.ID, Kind: "export", CreatedAt: now, UpdatedAt: now}, filePath: filepath.Join(app.DataDir, "outside.enc"), readyTime: now},
	} {
		if err := database.CreateUserDataRequest(ctx, test.request); err != nil {
			t.Fatal(err)
		}
		if _, err := database.ClaimUserDataRequest(ctx, test.request.ID, "export", now); err != nil {
			t.Fatal(err)
		}
		if err := database.FinishUserDataRequest(ctx, test.request.ID, "ready", "", test.filePath, int64(len(ciphertext)), test.readyTime); err != nil {
			t.Fatal(err)
		}
	}
	for _, test := range []struct {
		name       string
		token      string
		requestID  string
		wantStatus int
		wantBody   string
	}{
		{name: "owner download", token: ownerToken, requestID: "ready-export", wantStatus: http.StatusOK, wantBody: `{"format":1,"profile":{"username":"export-owner"}}`},
		{name: "other account", token: outsiderToken, requestID: "ready-export", wantStatus: http.StatusNotFound},
		{name: "expired export", token: ownerToken, requestID: "expired-export", wantStatus: http.StatusGone},
		{name: "path outside export root", token: ownerToken, requestID: "escaped-export", wantStatus: http.StatusInternalServerError},
		{name: "unknown request", token: ownerToken, requestID: "missing-export", wantStatus: http.StatusNotFound},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/users/data/export/"+test.requestID, nil)
			request.AddCookie(&http.Cookie{Name: app.userSessionCookieName(), Value: test.token})
			request.SetPathValue("id", test.requestID)
			response := httptest.NewRecorder()
			app.userDataExportDownload(response, request)
			if response.Code != test.wantStatus {
				t.Fatalf("download status=%d body=%s, want %d", response.Code, response.Body.String(), test.wantStatus)
			}
			if test.wantBody != "" && response.Body.String() != test.wantBody {
				t.Fatalf("download body=%q, want %q", response.Body.String(), test.wantBody)
			}
			if test.wantStatus == http.StatusOK && (response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Referrer-Policy") != "no-referrer") {
				t.Fatalf("sensitive download headers = %v", response.Header())
			}
		})
	}
	statusRequest := httptest.NewRequest(http.MethodGet, "/api/v1/users/data/requests/ready-export", nil)
	statusRequest.SetPathValue("request_id", "ready-export")
	statusRequest.Header.Set("Authorization", "Bearer "+ownerAPIToken)
	statusRequest.AddCookie(&http.Cookie{Name: app.userSessionCookieName(), Value: ownerToken})
	statusResponse := httptest.NewRecorder()
	app.userDataRequestAPI(statusResponse, statusRequest)
	if statusResponse.Code != http.StatusOK || !strings.Contains(statusResponse.Body.String(), `"download_url"`) || strings.Contains(statusResponse.Body.String(), readyPath) {
		t.Fatalf("owner request status=%d body=%s", statusResponse.Code, statusResponse.Body.String())
	}
	statusRequest = httptest.NewRequest(http.MethodGet, "/api/v1/users/data/requests/ready-export", nil)
	statusRequest.SetPathValue("request_id", "ready-export")
	statusRequest.Header.Set("Authorization", "Bearer "+outsiderAPIToken)
	statusRequest.AddCookie(&http.Cookie{Name: app.userSessionCookieName(), Value: outsiderToken})
	statusResponse = httptest.NewRecorder()
	app.userDataRequestAPI(statusResponse, statusRequest)
	if statusResponse.Code != http.StatusNotFound {
		t.Fatalf("cross-owner request status=%d body=%s", statusResponse.Code, statusResponse.Body.String())
	}
}

func TestPrivacyRequestWorkerProcessesQueuedExportsAndMarksLostWorkers(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := database.CreateUser(ctx, store.User{Username: "worker-export", Email: "worker-export@example.test", PasswordHash: "hash", Verified: true}); err != nil {
		t.Fatal(err)
	}
	user, err := database.UserByUsername(ctx, "worker-export")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for _, request := range []store.UserDataRequest{
		{ID: "worker-export-request", UserID: user.ID, Kind: "export", CreatedAt: now, UpdatedAt: now},
		{ID: "worker-lost-request", UserID: user.ID, Kind: "delete", CreatedAt: now.Add(-time.Hour), UpdatedAt: now.Add(-time.Hour)},
	} {
		if err := database.CreateUserDataRequest(ctx, request); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := database.ClaimUserDataRequest(ctx, "worker-lost-request", "delete", now.Add(-20*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := database.Write(ctx, store.UsersOwner, func(ctx context.Context, tx store.WriteTx) error {
		_, err := tx.ExecContext(ctx, `UPDATE user_data_requests SET attempts = 3 WHERE id = 'worker-lost-request'`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", []byte("12345678901234567890123456789012"))
	app.DataDir = t.TempDir()
	if err := app.processUserDataRequests(ctx); err != nil {
		t.Fatal(err)
	}
	export, err := database.UserDataRequest(ctx, "worker-export-request", user.ID)
	if err != nil || export.State != "ready" || export.FileSize == 0 {
		t.Fatalf("worker export = %#v, error = %v", export, err)
	}
	if info, err := os.Stat(export.FilePath); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("worker export file info = %v, error = %v", info, err)
	}
	lost, err := database.UserDataRequest(ctx, "worker-lost-request", user.ID)
	if err != nil || lost.State != "failed" || lost.ErrorCode != "worker_lost" || !lost.TerminalAt.Valid {
		t.Fatalf("lost worker request = %#v, error = %v", lost, err)
	}
}
