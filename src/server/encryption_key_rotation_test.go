package server

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/secret"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestReencryptSecurityReportRowsMigratesAESFieldsIdempotently(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	previous := []byte("0123456789abcdef0123456789abcdef")
	current := []byte("abcdef0123456789abcdef0123456789")
	body, err := service.EncryptSecret(previous, []byte("report body"))
	if err != nil {
		t.Fatal(err)
	}
	contact, err := service.EncryptSecret(previous, []byte("report contact"))
	if err != nil {
		t.Fatal(err)
	}
	if err := database.Write(ctx, store.ServerOwner, func(ctx context.Context, tx store.WriteTx) error {
		_, err := tx.ExecContext(ctx, database.Bind(`INSERT INTO security_reports (tracking_id, id_window, severity, component, body_enc, body_alg, contact_enc, token_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`), "report-rotation-1", 1, "low", "server", body, "aes-256-gcm", contact, "hashed-token")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	app := &App{Store: database}
	if err := app.reencryptSecurityReportRows(ctx, current, previous); err != nil {
		t.Fatal(err)
	}
	readCiphertexts := func() ([]byte, []byte) {
		t.Helper()
		var bodyCipher, contactCipher []byte
		if err := database.Read(ctx, store.ServerOwner, func(ctx context.Context, db store.ReadOnlyDatabase) error {
			return db.QueryRowContext(ctx, database.Bind(`SELECT body_enc, contact_enc FROM security_reports WHERE tracking_id = ?`), "report-rotation-1").Scan(&bodyCipher, &contactCipher)
		}); err != nil {
			t.Fatal(err)
		}
		return bodyCipher, contactCipher
	}
	bodyCipher, contactCipher := readCiphertexts()
	for _, test := range []struct {
		name       string
		ciphertext []byte
		want       string
	}{{name: "body", ciphertext: bodyCipher, want: "report body"}, {name: "contact", ciphertext: contactCipher, want: "report contact"}} {
		plain, err := service.DecryptSecret(current, test.ciphertext)
		if err != nil || string(plain) != test.want {
			t.Errorf("%s did not decrypt with replacement key: plaintext=%q error=%v", test.name, plain, err)
		}
		clear(plain)
		if _, err := service.DecryptSecret(previous, test.ciphertext); err == nil {
			t.Errorf("%s remains encrypted under previous key", test.name)
		}
	}
	if err := app.reencryptSecurityReportRows(ctx, current, previous); err != nil {
		t.Fatalf("repeat migration: %v", err)
	}
	newBody, newContact := readCiphertexts()
	for _, test := range []struct {
		name string
		old  []byte
		new  []byte
	}{{name: "body", old: bodyCipher, new: newBody}, {name: "contact", old: contactCipher, new: newContact}} {
		if string(test.old) != string(test.new) {
			t.Errorf("idempotent %s migration changed already-rotated ciphertext", test.name)
		}
	}
}

func TestRotateEncryptionKeyCompletesFileDatabaseAndAuditLifecycle(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	database, err := store.Open(ctx, "sqlite", "", filepath.Join(dir, "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	current := []byte("0123456789abcdef0123456789abcdef")
	credential, err := secret.Encrypt(current, []byte("provider-password"))
	if err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "server.d"), 0700); err != nil {
		t.Fatal(err)
	}
	providerConfig := "auth:\n  oidc:\n    enabled: true\n    providers:\n      - name: corp\n        enabled: true\n        issuer: https://id.example.test\n        client_id: corp-client\n        pkce: true\n        use_state: true\n        use_nonce: true\n"
	if err := os.WriteFile(filepath.Join(dir, "server.d", "auth.yml"), []byte(providerConfig), 0600); err != nil {
		t.Fatal(err)
	}
	secrets := "security:\n  encryption_key: " + base64.StdEncoding.EncodeToString(current) + "\n  encryption_key_version: 1\nauth:\n  oidc:\n    providers:\n      - name: corp\n        client_secret: enc:v1:" + base64.StdEncoding.EncodeToString(credential) + "\n"
	if err := os.WriteFile(filepath.Join(dir, "secrets.yml"), []byte(secrets), 0600); err != nil {
		t.Fatal(err)
	}
	body, err := service.EncryptSecret(current, []byte("sensitive report"))
	if err != nil {
		t.Fatal(err)
	}
	contact, err := service.EncryptSecret(current, []byte("researcher contact"))
	if err != nil {
		t.Fatal(err)
	}
	if err := database.Write(ctx, store.ServerOwner, func(ctx context.Context, tx store.WriteTx) error {
		_, err := tx.ExecContext(ctx, database.Bind(`INSERT INTO security_reports (tracking_id, id_window, severity, component, body_enc, body_alg, contact_enc, token_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`), "report-full-rotation", 1, "low", "server", body, "aes-256-gcm", contact, "hashed-token")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Server.Security.EncryptionKey = base64.StdEncoding.EncodeToString(current)
	cfg.Server.Security.EncryptionKeyVersion = 1
	app := &App{Config: cfg, ConfigPath: configPath, Store: database}
	writer, err := audit.Open(filepath.Join(dir, "logs"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	app.SetAuditLogger(writer)
	t.Cleanup(func() {
		if err := writer.Close(); err != nil {
			t.Errorf("close audit writer: %v", err)
		}
	})
	if err := app.RotateEncryptionKey(ctx, "admin:7", "planned encryption key replacement", "192.0.2.8"); err != nil {
		t.Fatal(err)
	}
	rotatedKey, err := base64.StdEncoding.DecodeString(app.configSnapshot().Server.Security.EncryptionKey)
	if err != nil || len(rotatedKey) != 32 || app.configSnapshot().Server.Security.EncryptionKeyVersion != 2 {
		t.Fatalf("runtime encryption key state is invalid: version=%d err=%v", app.configSnapshot().Server.Security.EncryptionKeyVersion, err)
	}
	defer clear(rotatedKey)
	data, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), base64.StdEncoding.EncodeToString(rotatedKey)) {
		t.Fatal("active secrets file does not contain the replacement key")
	}
	var reportBody, reportContact []byte
	if err := database.Read(ctx, store.ServerOwner, func(ctx context.Context, db store.ReadOnlyDatabase) error {
		return db.QueryRowContext(ctx, database.Bind(`SELECT body_enc, contact_enc FROM security_reports WHERE tracking_id = ?`), "report-full-rotation").Scan(&reportBody, &reportContact)
	}); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name       string
		ciphertext []byte
		want       string
	}{{name: "report body", ciphertext: reportBody, want: "sensitive report"}, {name: "report contact", ciphertext: reportContact, want: "researcher contact"}} {
		plain, err := service.DecryptSecret(rotatedKey, test.ciphertext)
		if err != nil || string(plain) != test.want {
			t.Errorf("%s did not migrate: plaintext=%q error=%v", test.name, plain, err)
		}
		clear(plain)
	}
	previous, err := database.AppSecret(ctx, "encryption_key_previous")
	if err != nil {
		t.Fatal(err)
	}
	wrapped, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(previous.Value, "enc:v1:"))
	if err != nil {
		t.Fatal(err)
	}
	oldKey, err := secret.Decrypt(rotatedKey, wrapped)
	if err != nil || string(oldKey) != string(current) {
		t.Fatalf("stored previous key could not be recovered: %v", err)
	}
	clear(oldKey)
	if _, err := database.AppSecret(ctx, "encryption_key_rotation_audit"); err == nil {
		t.Fatal("completed rotation audit intent remains")
	}
	loaded, err := config.Load(configPath)
	if err != nil || loaded.Server.Security.EncryptionKeyVersion != 2 || loaded.Server.Security.EncryptionKey != base64.StdEncoding.EncodeToString(rotatedKey) {
		t.Fatalf("rotated secrets do not reload: version=%d error=%v", loaded.Server.Security.EncryptionKeyVersion, err)
	}
	if len(loaded.Server.Auth.OIDC.Providers) != 1 || loaded.Server.Auth.OIDC.Providers[0].ClientSecret != "provider-password" {
		t.Fatal("encrypted provider credential did not survive encryption key rotation")
	}
}

func TestRecoverEncryptionKeyRotationActivatesStagedKeyAndCompletesMigration(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	database, err := store.Open(ctx, "sqlite", "", filepath.Join(dir, "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	previous := []byte("0123456789abcdef0123456789abcdef")
	current := []byte("abcdef0123456789abcdef0123456789")
	configPath := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "secrets.yml"), []byte("server:\n  security:\n    encryption_key: "+base64.StdEncoding.EncodeToString(previous)+"\n    encryption_key_version: 1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := config.StageEncryptionKeyRotation(configPath, previous, current, 2); err != nil {
		t.Fatal(err)
	}
	wrapped, err := secret.Encrypt(current, previous)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.BeginEncryptionKeyRotation(ctx, "enc:v1:"+base64.StdEncoding.EncodeToString(wrapped), 2, "cli:root", "recover interrupted key replacement", "local", time.Now()); err != nil {
		t.Fatal(err)
	}
	body, err := service.EncryptSecret(previous, []byte("report from before restart"))
	if err != nil {
		t.Fatal(err)
	}
	if err := database.Write(ctx, store.ServerOwner, func(ctx context.Context, tx store.WriteTx) error {
		_, err := tx.ExecContext(ctx, database.Bind(`INSERT INTO security_reports (tracking_id, id_window, severity, component, body_enc, body_alg, token_hash) VALUES (?, ?, ?, ?, ?, ?, ?)`), "report-recovery-rotation", 1, "low", "server", body, "aes-256-gcm", "hashed-token")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Server.Security.EncryptionKey = base64.StdEncoding.EncodeToString(previous)
	cfg.Server.Security.EncryptionKeyVersion = 1
	app := &App{Config: cfg, ConfigPath: configPath, Store: database}
	writer, err := audit.Open(filepath.Join(dir, "logs"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	app.SetAuditLogger(writer)
	t.Cleanup(func() {
		if err := writer.Close(); err != nil {
			t.Errorf("close audit writer: %v", err)
		}
	})
	if err := app.RecoverEncryptionKeyRotation(ctx, writer.Append); err != nil {
		t.Fatal(err)
	}
	if app.configSnapshot().Server.Security.EncryptionKey != base64.StdEncoding.EncodeToString(current) || app.configSnapshot().Server.Security.EncryptionKeyVersion != 2 {
		t.Fatal("startup recovery did not load the staged key")
	}
	if _, err := os.Stat(filepath.Join(dir, "secrets.yml.new")); !os.IsNotExist(err) {
		t.Fatalf("staged file remains after recovery: %v", err)
	}
	var rotated []byte
	if err := database.Read(ctx, store.ServerOwner, func(ctx context.Context, db store.ReadOnlyDatabase) error {
		return db.QueryRowContext(ctx, database.Bind(`SELECT body_enc FROM security_reports WHERE tracking_id = ?`), "report-recovery-rotation").Scan(&rotated)
	}); err != nil {
		t.Fatal(err)
	}
	plain, err := service.DecryptSecret(current, rotated)
	if err != nil || string(plain) != "report from before restart" {
		t.Fatalf("recovered report did not decrypt with the active key: %v", err)
	}
	clear(plain)
	if _, err := database.AppSecret(ctx, "encryption_key_rotation_audit"); err == nil {
		t.Fatal("recovered rotation audit intent remains")
	}
}

func TestRecoverEncryptionKeyRotationResumesStageWrittenBeforeDatabaseIntent(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	database, err := store.Open(ctx, "sqlite", "", filepath.Join(dir, "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	previous := []byte("0123456789abcdef0123456789abcdef")
	current := []byte("abcdef0123456789abcdef0123456789")
	configPath := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "secrets.yml"), []byte("server:\n  security:\n    encryption_key: "+base64.StdEncoding.EncodeToString(previous)+"\n    encryption_key_version: 1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := config.StageEncryptionKeyRotation(configPath, previous, current, 2); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Server.Security.EncryptionKey = base64.StdEncoding.EncodeToString(previous)
	cfg.Server.Security.EncryptionKeyVersion = 1
	app := &App{Config: cfg, ConfigPath: configPath, Store: database}
	var auditEntries []audit.Entry
	writer, err := audit.Open(filepath.Join(dir, "logs"), func(_ context.Context, entry audit.Entry) error {
		auditEntries = append(auditEntries, entry)
		return nil
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	app.SetAuditLogger(writer)
	t.Cleanup(func() {
		if err := writer.Close(); err != nil {
			t.Errorf("close audit writer: %v", err)
		}
	})
	if err := app.RecoverEncryptionKeyRotation(ctx, writer.Append); err != nil {
		t.Fatal(err)
	}
	if app.configSnapshot().Server.Security.EncryptionKey != base64.StdEncoding.EncodeToString(current) || app.configSnapshot().Server.Security.EncryptionKeyVersion != 2 {
		t.Fatal("startup recovery did not activate the staged replacement key")
	}
	if _, err := os.Stat(filepath.Join(dir, "secrets.yml.new")); !os.IsNotExist(err) {
		t.Fatalf("staged file remains after recovery: %v", err)
	}
	if _, err := database.AppSecret(ctx, "encryption_key_rotation_audit"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("recovery audit intent remains or is unreadable: %v", err)
	}
	if len(auditEntries) != 1 || auditEntries[0].Actor.Type != "system" || !strings.Contains(auditEntries[0].Reason, "not durably recorded") {
		t.Fatalf("stage-only recovery audit does not explain missing intent metadata: %+v", auditEntries)
	}
}
