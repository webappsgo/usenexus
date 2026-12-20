package store

import (
	"context"
	"encoding/base64"
	"path/filepath"
	"testing"

	"github.com/webappsgo/usenexus/src/secret"
)

func TestReencryptInstallationSecretColumnsMigratesDatabaseCiphertexts(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	previousKey := []byte("0123456789abcdef0123456789abcdef")
	currentKey := []byte("abcdef0123456789abcdef0123456789")
	seal := func(value string) []byte {
		t.Helper()
		ciphertext, err := secret.Encrypt(previousKey, []byte(value))
		if err != nil {
			t.Fatal(err)
		}
		return ciphertext
	}
	adminCipher := seal("admin totp secret")
	if err := database.CreateAdmin(ctx, Admin{Username: "rotation-admin", Email: "rotation-admin@example.test", PasswordHash: "hash", TOTPSecret: adminCipher}); err != nil {
		t.Fatal(err)
	}
	userCipher := seal("user totp secret")
	if err := database.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		_, err := tx.ExecContext(ctx, database.Bind(`INSERT INTO user_totp_secrets (user_id, secret, enabled) VALUES (?, ?, 1)`), "rotation-user", userCipher)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	peerCipher := seal("peer password")
	if _, err := database.CreatePeer(ctx, Peer{Hostname: "news.example.test", Port: 563, TLS: true, Direction: "out", AuthUser: "feed", CredentialCiphertext: peerCipher, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	webhookCipher := seal("webhook signing secret")
	if err := database.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		_, err := tx.ExecContext(ctx, database.Bind(`INSERT INTO webhooks (id, endpoint_url, secret_ciphertext, events, enabled) VALUES (?, ?, ?, ?, 1)`), "rotation-webhook", "https://hooks.example.test/", webhookCipher, `[]`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	domain, err := database.CreateCustomDomain(ctx, CustomDomain{OwnerType: "user", OwnerID: "rotation-user", Domain: "lists.example.test", VerificationToken: "verification-token"}, "user", "rotation-user")
	if err != nil {
		t.Fatal(err)
	}
	credentialsCipher := seal(`{"api_token":"cloudflare-token"}`)
	certificateCipher := seal("certificate pem")
	privateKeyCipher := seal("private key pem")
	if err := database.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		_, err := tx.ExecContext(ctx, database.Bind(`UPDATE custom_domains SET ssl_credentials = ?, ssl_cert_pem = ?, ssl_key_pem = ? WHERE id = ?`), base64.StdEncoding.EncodeToString(credentialsCipher), base64.StdEncoding.EncodeToString(certificateCipher), base64.StdEncoding.EncodeToString(privateKeyCipher), domain.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	cacheCipher := seal("ACME private cache")
	if err := database.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		_, err := tx.ExecContext(ctx, database.Bind(`INSERT INTO custom_domain_acme_cache (cache_key, ciphertext) VALUES (?, ?)`), "rotation-cache", cacheCipher)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := database.ReencryptInstallationSecretColumns(ctx, previousKey, currentKey); err != nil {
		t.Fatalf("reencrypt installation-secret data: %v", err)
	}
	for _, test := range []struct {
		owner, query string
		args         []any
		encoded      bool
		want         string
	}{
		{owner: "users", query: `SELECT totp_secret FROM admins WHERE username = ?`, args: []any{"rotation-admin"}, want: "admin totp secret"},
		{owner: "users", query: `SELECT secret FROM user_totp_secrets WHERE user_id = ?`, args: []any{"rotation-user"}, want: "user totp secret"},
		{owner: "server", query: `SELECT auth_pass_ciphertext FROM peers WHERE hostname = ?`, args: []any{"news.example.test"}, want: "peer password"},
		{owner: "server", query: `SELECT secret_ciphertext FROM webhooks WHERE id = ?`, args: []any{"rotation-webhook"}, want: "webhook signing secret"},
		{owner: "users", query: `SELECT ssl_credentials FROM custom_domains WHERE id = ?`, args: []any{domain.ID}, encoded: true, want: `{"api_token":"cloudflare-token"}`},
		{owner: "users", query: `SELECT ssl_cert_pem FROM custom_domains WHERE id = ?`, args: []any{domain.ID}, encoded: true, want: "certificate pem"},
		{owner: "users", query: `SELECT ssl_key_pem FROM custom_domains WHERE id = ?`, args: []any{domain.ID}, encoded: true, want: "private key pem"},
		{owner: "users", query: `SELECT ciphertext FROM custom_domain_acme_cache WHERE cache_key = ?`, args: []any{"rotation-cache"}, want: "ACME private cache"},
	} {
		databaseOwner := ServerOwner
		if test.owner == "users" {
			databaseOwner = UsersOwner
		}
		var stored []byte
		if err := database.Read(ctx, databaseOwner, func(ctx context.Context, db ReadOnlyDatabase) error {
			return db.QueryRowContext(ctx, test.query, test.args...).Scan(&stored)
		}); err != nil {
			t.Fatal(err)
		}
		ciphertext := stored
		if test.encoded {
			ciphertext, err = base64.StdEncoding.DecodeString(string(stored))
			if err != nil {
				t.Fatal(err)
			}
		}
		plaintext, err := secret.Decrypt(currentKey, ciphertext)
		if err != nil || string(plaintext) != test.want {
			t.Errorf("%s ciphertext = %q, err=%v", test.query, plaintext, err)
		}
	}
	if err := database.ReencryptInstallationSecretColumns(ctx, previousKey, currentKey); err != nil {
		t.Fatalf("second idempotent migration: %v", err)
	}
}
