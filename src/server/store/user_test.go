package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestUserAccountPersistence(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "users.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})

	user := User{Username: "Reader", Email: "Reader@Example.test", DisplayName: " Reader ", PasswordHash: "argon-hash"}
	if err := s.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	got, err := s.UserByUsername(ctx, "READER")
	if err != nil || got.Username != "reader" || got.Email != "reader@example.test" || got.PasswordHash != "argon-hash" {
		t.Fatalf("user lookup = %+v, %v", got, err)
	}
	if err := s.CreateUser(ctx, User{Username: "reader", Email: "other@example.test", PasswordHash: "hash"}); err == nil {
		t.Fatal("case-insensitive duplicate username was accepted")
	}
	if err := s.UpdateUserProfile(ctx, got.ID, "Updated", "notify@example.test", "America/New_York"); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateUserEmailVerification(ctx, UserEmailVerification{TokenHash: "email-hash", UserID: got.ID, Email: got.Email, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	got, err = s.VerifyUserEmail(ctx, "email-hash", now)
	if err != nil || !got.Verified {
		t.Fatalf("verify user = %+v, %v", got, err)
	}
	if _, err := s.VerifyUserEmail(ctx, "email-hash", now); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("verification replay error = %v", err)
	}
	if err := s.CreateUser(ctx, User{Username: "other", Email: "other@example.test", PasswordHash: "hash", Verified: true}); err != nil {
		t.Fatal(err)
	}
	users, err := s.ListUsers(ctx, 10, 0)
	if err != nil || len(users) != 2 {
		t.Fatalf("listed users = %d, %v", len(users), err)
	}
	moderated, err := s.SearchUsersForModeration(ctx, "other@EXAMPLE", "active", "user", 1, 0)
	if err != nil || len(moderated) != 1 || moderated[0].Username != "other" {
		t.Fatalf("moderation search = %+v, %v", moderated, err)
	}
	moderated, err = s.SearchUsersForModeration(ctx, "reader", "pending_verification", "", 50, 0)
	if err != nil || len(moderated) != 0 {
		t.Fatalf("pending verification search = %+v, %v", moderated, err)
	}
	if err := s.SetUserSuspended(ctx, got.ID, true); err != nil {
		t.Fatal(err)
	}
	if active, err := s.UserByID(ctx, got.ID); err != nil || !active.Suspended {
		t.Fatalf("suspended user = %+v, %v", active, err)
	}
	if err := s.SetUserSuspended(ctx, got.ID, false); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkUserActive(ctx, got.ID, now); err != nil {
		t.Fatal(err)
	}
}

func TestUserSessionAndTokenPersistence(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "auth.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})
	user := User{Username: "reader", Email: "reader@example.test", PasswordHash: "hash", Verified: true}
	if err := s.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	user, err = s.UserByUsername(ctx, user.Username)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	session := UserSession{TokenHash: "session-digest", CSRFHash: "csrf-digest", UserID: user.ID, ExpiresAt: now.Add(time.Hour)}
	if err := s.CreateUserSession(ctx, session); err != nil {
		t.Fatal(err)
	}
	stored, err := s.UserSessionByToken(ctx, session.TokenHash, now)
	if err != nil || stored.CSRFHash != session.CSRFHash {
		t.Fatalf("session = %+v, %v", stored, err)
	}
	listed, err := s.ListUserSessions(ctx, user.ID, now)
	if err != nil || len(listed) != 1 {
		t.Fatalf("listed sessions = %d, %v", len(listed), err)
	}
	if err := s.DeleteUserSession(ctx, user.ID, session.TokenHash); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UserSessionByToken(ctx, session.TokenHash, now); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("revoked session error = %v", err)
	}

	apiToken := UserAPIToken{UserID: user.ID, Name: "cli", TokenHash: "api-digest", TokenPrefix: "usr_abcd", TokenLast4: "wxyz", Scope: "read"}
	if err := s.CreateUserAPIToken(ctx, apiToken); err != nil {
		t.Fatal(err)
	}
	storedToken, err := s.UserAPITokenByHash(ctx, apiToken.TokenHash, now)
	if err != nil || storedToken.Scope != "read" || storedToken.TokenLast4 != "wxyz" {
		t.Fatalf("API token = %+v, %v", storedToken, err)
	}
	if err := s.TouchUserAPIToken(ctx, apiToken.TokenHash, now); err != nil {
		t.Fatal(err)
	}
	tokens, err := s.ListUserAPITokens(ctx, user.ID)
	if err != nil || len(tokens) != 1 || tokens[0].TokenHash != "api-digest" {
		t.Fatalf("listed tokens = %+v, %v", tokens, err)
	}
	if _, err := s.usersWriteDB.ExecContext(ctx, `UPDATE users SET suspended = 1 WHERE id = ?`, user.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UserAPITokenByHash(ctx, apiToken.TokenHash, now); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("suspended API token lookup error = %v", err)
	}
	if err := s.RevokeUserAPIToken(ctx, user.ID, tokens[0].ID); err != nil {
		t.Fatal(err)
	}
	if tokens, err := s.ListUserAPITokens(ctx, user.ID); err != nil || len(tokens) != 0 {
		t.Fatalf("tokens after revocation = %d, %v", len(tokens), err)
	}
}

func TestUserPrivacySettingsDefaultsAndUpdates(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "privacy.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})
	if err := s.CreateUser(ctx, User{Username: "privacy-user", Email: "privacy@example.test", PasswordHash: "hash"}); err != nil {
		t.Fatal(err)
	}
	user, err := s.UserByUsername(ctx, "privacy-user")
	if err != nil {
		t.Fatal(err)
	}
	wantDefaults := UserPrivacySettings{Visibility: "public", ShowEmail: false, ShowActivity: true, ShowOrgs: true, Searchable: true, OrgVisibility: true}
	settings, err := s.UserPrivacySettings(ctx, user.ID)
	if err != nil || settings != wantDefaults {
		t.Fatalf("privacy defaults = %+v, %v; want %+v", settings, err, wantDefaults)
	}
	profiles, err := s.SearchPublicUsers(ctx, "privacy", 20)
	if err != nil || len(profiles) != 1 || profiles[0].Username != "privacy-user" || profiles[0].Email != "" {
		t.Fatalf("default public profile search = %+v, %v", profiles, err)
	}
	wantUpdated := UserPrivacySettings{Visibility: "private", ShowEmail: true, ShowActivity: false, ShowOrgs: false, Searchable: false, OrgVisibility: false}
	if err := s.UpdateUserPrivacySettings(ctx, user.ID, wantUpdated); err != nil {
		t.Fatal(err)
	}
	settings, err = s.UserPrivacySettings(ctx, user.ID)
	if err != nil || settings != wantUpdated {
		t.Fatalf("updated privacy settings = %+v, %v; want %+v", settings, err, wantUpdated)
	}
	profiles, err = s.SearchPublicUsers(ctx, "privacy", 20)
	if err != nil || len(profiles) != 0 {
		t.Fatalf("private/unsearchable profile appeared in search = %+v, %v", profiles, err)
	}
}

func TestEnsureUserColumnsRemovesLegacyLanguageField(t *testing.T) {
	ctx := context.Background()
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "legacy-users.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if _, err := db.Exec(`CREATE TABLE users (id TEXT PRIMARY KEY, language TEXT NOT NULL DEFAULT 'en')`); err != nil {
		t.Fatal(err)
	}
	if err := ensureUserColumns(ctx, db, "sqlite"); err != nil {
		t.Fatal(err)
	}
	if hasLanguage, err := tableColumnExists(ctx, db, "sqlite", "users", "language"); err != nil || hasLanguage {
		t.Fatalf("legacy users.language column exists=%t, err=%v", hasLanguage, err)
	}
}

func TestEnsureTokenLast4ColumnMigratesExistingTokenTable(t *testing.T) {
	ctx := context.Background()
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "legacy-tokens.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if _, err := db.Exec(`CREATE TABLE tokens (id INTEGER PRIMARY KEY, token_prefix TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if err := ensureTokenLast4Column(ctx, db, "sqlite"); err != nil {
		t.Fatal(err)
	}
	if hasLast4, err := tableColumnExists(ctx, db, "sqlite", "tokens", "token_last4"); err != nil || !hasLast4 {
		t.Fatalf("tokens.token_last4 column exists=%t, err=%v", hasLast4, err)
	}
}

func TestUserAccountNotificationAndAppearanceSettings(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "settings.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})
	if hasLanguage, err := tableColumnExists(ctx, s.usersRead(), s.driver, "users", "language"); err != nil || hasLanguage {
		t.Fatalf("users.language column exists=%t, err=%v; language belongs to the visitor cookie", hasLanguage, err)
	}
	if err := s.CreateUser(ctx, User{Username: "settings-user", Email: "settings@example.test", PasswordHash: "hash"}); err != nil {
		t.Fatal(err)
	}
	user, err := s.UserByUsername(ctx, "settings-user")
	if err != nil {
		t.Fatal(err)
	}
	account, err := s.UserAccountSettings(ctx, user.ID)
	if err != nil || account.Timezone != "" {
		t.Fatalf("account settings defaults = %+v, %v", account, err)
	}
	account = UserAccountSettings{DisplayName: "Settings User", Bio: "News reader", Location: "Earth", Website: "https://example.test", Timezone: "America/New_York"}
	if err := s.UpdateUserAccountSettings(ctx, user.ID, account); err != nil {
		t.Fatal(err)
	}
	gotAccount, err := s.UserAccountSettings(ctx, user.ID)
	if err != nil || gotAccount != account {
		t.Fatalf("account settings = %+v, %v; want %+v", gotAccount, err, account)
	}
	notifications, appearance, err := s.UserNotificationAppearanceSettings(ctx, user.ID)
	wantNotifications := UserNotificationSettings{EmailSecurity: true, EmailMentions: true, EmailUpdates: true, EmailDigest: "weekly", PushEnabled: false, PushMentions: true}
	wantAppearance := UserAppearanceSettings{Theme: "dark", FontSize: "medium", ReduceMotion: false, DateFormat: "auto", TimeFormat: "auto"}
	if err != nil || notifications != wantNotifications || appearance != wantAppearance {
		t.Fatalf("settings defaults = %+v / %+v, %v", notifications, appearance, err)
	}
	wantNotifications.EmailUpdates, wantNotifications.EmailDigest = false, "daily"
	wantAppearance.Theme, wantAppearance.ReduceMotion, wantAppearance.DateFormat, wantAppearance.TimeFormat = "light", true, "DD/MM/YYYY", "12h"
	if err := s.UpdateUserNotificationSettings(ctx, user.ID, wantNotifications); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateUserAppearanceSettings(ctx, user.ID, wantAppearance); err != nil {
		t.Fatal(err)
	}
	notifications, appearance, err = s.UserNotificationAppearanceSettings(ctx, user.ID)
	if err != nil || notifications != wantNotifications || appearance != wantAppearance {
		t.Fatalf("updated settings = %+v / %+v, %v", notifications, appearance, err)
	}
}

func TestUserPasswordResetAndInviteAreSingleUse(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "recovery.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})
	user := User{Username: "reset-user", Email: "reset@example.test", PasswordHash: "old-hash", Verified: true}
	if err := s.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	user, err = s.UserByUsername(ctx, user.Username)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CreateUserSession(ctx, UserSession{TokenHash: "active-session", CSRFHash: "csrf", UserID: user.ID, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := s.CreateUserPasswordReset(ctx, UserPasswordReset{TokenHash: "reset-digest", UserID: user.ID, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := s.CompleteUserPasswordReset(ctx, "reset-digest", "new-hash", now); err != nil {
		t.Fatal(err)
	}
	updated, err := s.UserByID(ctx, user.ID)
	if err != nil || updated.PasswordHash != "new-hash" {
		t.Fatalf("reset password = %+v, %v", updated, err)
	}
	if sessions, err := s.ListUserSessions(ctx, user.ID, now); err != nil || len(sessions) != 0 {
		t.Fatalf("sessions after password reset = %d, %v", len(sessions), err)
	}
	if err := s.CompleteUserPasswordReset(ctx, "reset-digest", "replayed-hash", now); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("reset replay error = %v", err)
	}

	if err := s.CreateUserInvite(ctx, UserInvite{TokenHash: "invite-digest", Username: "invitee", Email: "invitee@example.test", CreatedBy: "admin-1", MaxUses: 1, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	invited, err := s.CompleteUserInvite(ctx, "invite-digest", "invitee@example.test", "invite-hash", true, now)
	if err != nil || invited.Username != "invitee" || !invited.Verified {
		t.Fatalf("invite acceptance = %+v, %v", invited, err)
	}
	if _, err := s.CompleteUserInvite(ctx, "invite-digest", "invitee@example.test", "second-hash", true, now); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("invite replay error = %v", err)
	}
}

func TestUserPasswordResetWithHistoryIsAtomicAndSingleUse(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "password-history.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})

	user := User{Username: "history-user", Email: "history@example.test", PasswordHash: "old-password-hash", Verified: true}
	if err := s.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	user, err = s.UserByUsername(ctx, user.Username)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := s.CreateUserPasswordReset(ctx, UserPasswordReset{TokenHash: "history-reset", UserID: user.ID, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := s.CompleteUserPasswordResetWithHistory(ctx, "history-reset", user.PasswordHash, "new-password-hash", 2, now); err != nil {
		t.Fatal(err)
	}
	updated, err := s.UserByID(ctx, user.ID)
	if err != nil || updated.PasswordHash != "new-password-hash" {
		t.Fatalf("reset user = %+v, %v", updated, err)
	}
	history, err := s.UserPasswordHistory(ctx, user.ID)
	if err != nil || len(history) != 1 || history[0] != user.PasswordHash {
		t.Fatalf("reset password history = %v, %v", history, err)
	}
	if err := s.CompleteUserPasswordResetWithHistory(ctx, "history-reset", user.PasswordHash, "replay-hash", 2, now); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("reset replay error = %v", err)
	}
}

func TestCleanupUserAuthRecordsRemovesExpiredCredentials(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "cleanup.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})
	now := time.Now().UTC().Truncate(time.Second)
	for _, statement := range []string{
		`INSERT INTO admin_sessions (token_hash, admin_id, csrf_hash, expires_at) VALUES ('expired-admin', 'admin', 'csrf', ?)`,
		`INSERT INTO tokens (owner_type, owner_id, name, token_hash, token_prefix, expires_at) VALUES ('admin', 'admin', 'expired', 'expired-token', 'prefix', ?)`,
		`INSERT INTO tokens (owner_type, owner_id, name, token_hash, token_prefix, expires_at) VALUES ('admin', 'admin', 'active', 'active-token', 'prefix', ?)`,
		`INSERT INTO org_invites (token_hash, org_id, created_by, expires_at) VALUES ('expired-org-invite', 'org', 'admin', ?)`,
		`INSERT INTO org_creation_invites (token_hash, created_by, expires_at) VALUES ('expired-org-create', 'admin', ?)`,
		`INSERT INTO subscription_confirmations (token_hash, subscription_id, expires_at) VALUES ('expired-subscription', 'subscription', ?)`,
	} {
		var expiry time.Time
		if strings.Contains(statement, "active-token") {
			expiry = now.Add(time.Hour)
		} else {
			expiry = now.Add(-time.Hour)
		}
		db := s.usersWriteDB
		if strings.Contains(statement, "admin_sessions") {
			db = s.serverWriteDB
		}
		if _, err := db.ExecContext(ctx, statement, expiry); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.CleanupUserAuthRecords(ctx, now); err != nil {
		t.Fatal(err)
	}
	for _, check := range []struct {
		table string
		where string
		want  int
	}{
		{table: "admin_sessions", where: "token_hash = 'expired-admin'", want: 0},
		{table: "tokens", where: "token_hash = 'expired-token'", want: 0},
		{table: "tokens", where: "token_hash = 'active-token'", want: 1},
		{table: "org_invites", where: "token_hash = 'expired-org-invite'", want: 0},
		{table: "org_creation_invites", where: "token_hash = 'expired-org-create'", want: 0},
		{table: "subscription_confirmations", where: "token_hash = 'expired-subscription'", want: 0},
	} {
		var count int
		db := s.usersWriteDB
		if check.table == "admin_sessions" {
			db = s.serverWriteDB
		}
		if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+check.table+" WHERE "+check.where).Scan(&count); err != nil || count != check.want {
			t.Errorf("%s cleanup count = %d, %v; want %d", check.table, count, err, check.want)
		}
	}
}
