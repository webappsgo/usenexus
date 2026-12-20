package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestRotateInstallationSecretMigratesAndAuditsSynchronously(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	if err := database.EnsureGeneratedAppSecrets(ctx); err != nil {
		t.Fatal(err)
	}
	secretRow, err := database.AppSecret(ctx, "installation_secret")
	if err != nil {
		t.Fatal(err)
	}
	oldKey, err := base64.RawStdEncoding.DecodeString(secretRow.Value)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(oldKey)
	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", oldKey)
	app.ConfigPath = configPath
	app.DataDir = filepath.Join(configDir, "data")
	logDir := filepath.Join(configDir, "logs")
	if err := os.MkdirAll(logDir, 0700); err != nil {
		t.Fatal(err)
	}
	writer, err := audit.Open(logDir, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = writer.Close() })
	app.SetAuditLogger(writer)
	ciphertext, err := service.EncryptSecret(oldKey, []byte("retained secret"))
	if err != nil {
		t.Fatal(err)
	}
	if err := app.RotateInstallationSecret(ctx, "admin:rotation-admin", "scheduled key lifecycle replacement", "192.0.2.9"); err != nil {
		t.Fatalf("rotate installation secret: %v", err)
	}
	rotated, err := database.AppSecret(ctx, "installation_secret")
	if err != nil || rotated.Value == secretRow.Value {
		t.Fatalf("current installation secret = %+v, %v", rotated, err)
	}
	plaintext, usedPrevious, err := app.decryptInstallationSecret(ctx, ciphertext)
	if err != nil || !usedPrevious || string(plaintext) != "retained secret" {
		t.Fatalf("in-flight ciphertext decrypt = %q, previous=%t, err=%v", plaintext, usedPrevious, err)
	}
	clear(plaintext)
	if _, err := database.AppSecret(ctx, "installation_secret_rotation_audit"); err == nil {
		t.Fatal("rotation recovery intent remains after successful completion")
	}
	data, err := os.ReadFile(filepath.Join(logDir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	var entry audit.Entry
	if len(lines) != 1 || json.Unmarshal([]byte(lines[0]), &entry) != nil || entry.Event != "security.installation_secret_rotated" || entry.Reason != "scheduled key lifecycle replacement" {
		t.Fatalf("rotation audit entry = %q", data)
	}
}

func TestRecoverInstallationSecretRotationReencryptsPGPAndAuditsIntent(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	if err := database.EnsureGeneratedAppSecrets(ctx); err != nil {
		t.Fatal(err)
	}
	current, err := database.AppSecret(ctx, "installation_secret")
	if err != nil {
		t.Fatal(err)
	}
	previousKey, err := base64.RawStdEncoding.DecodeString(current.Value)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(previousKey)
	currentKey := []byte("0123456789abcdef0123456789abcdef")
	if base64.RawStdEncoding.EncodeToString(currentKey) == current.Value {
		currentKey = []byte("abcdef0123456789abcdef0123456789")
	}
	defer clear(currentKey)
	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	oldApp := &App{ConfigPath: configPath, installationKey: previousKey}
	if err := os.MkdirAll(oldApp.securityPGPDirectory(), 0700); err != nil {
		t.Fatal(err)
	}
	privateEnvelope, err := oldApp.encryptSecurityPGPPrivate([]byte("test private key envelope contents"))
	if err != nil {
		t.Fatal(err)
	}
	if err := writeSecurityPGPAtomic(filepath.Join(oldApp.securityPGPDirectory(), "pgp.priv.asc.enc"), privateEnvelope, 0600); err != nil {
		t.Fatal(err)
	}
	if err := database.BeginAppSecretRotation(ctx, "installation_secret", base64.RawStdEncoding.EncodeToString(currentKey), "admin:7", "planned installation secret rotation", "192.0.2.9", time.Now()); err != nil {
		t.Fatal(err)
	}
	app := &App{Store: database, ConfigPath: configPath, DataDir: t.TempDir(), installationKey: currentKey}
	var entries []audit.Entry
	appendAudit := func(_ context.Context, entry audit.Entry) error {
		entries = append(entries, entry)
		return nil
	}
	if err := app.RecoverInstallationSecretRotation(ctx, appendAudit); err != nil {
		t.Fatalf("recover installation secret rotation: %v", err)
	}
	if len(entries) != 1 || entries[0].Event != "security.installation_secret_rotated" || entries[0].Actor.Type != "admin" || entries[0].Actor.ID != "7" || entries[0].Reason != "planned installation secret rotation" || entries[0].Details["recovered"] != true {
		t.Fatalf("recovery audit entry = %+v", entries)
	}
	active, err := os.ReadFile(filepath.Join(app.securityPGPDirectory(), "pgp.priv.asc.enc"))
	if err != nil {
		t.Fatal(err)
	}
	if plaintext, err := app.decryptSecurityPGPPrivate(active); err != nil || string(plaintext) != "test private key envelope contents" {
		t.Fatalf("re-encrypted PGP private key = %q, err=%v", plaintext, err)
	}
	if _, err := database.AppSecret(ctx, "installation_secret_rotation_audit"); err == nil {
		t.Fatal("completed rotation intent remains in the database")
	}
	if _, err := database.AppSecret(ctx, "installation_secret_previous"); err != nil {
		t.Fatalf("previous key was not retained for its grace period: %v", err)
	}
	if err := app.RecoverInstallationSecretRotation(ctx, appendAudit); err != nil || len(entries) != 1 {
		t.Fatalf("completed rotation recovery ran again: audit entries=%d, err=%v", len(entries), err)
	}
}
