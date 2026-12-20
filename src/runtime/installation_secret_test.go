package runtime

import (
	"bytes"
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"

	"github.com/webappsgo/usenexus/src/server/store"
)

func TestInstallationSecretMigratesLegacyFileIntoDatabase(t *testing.T) {
	ctx := context.Background()
	configDir := t.TempDir()
	database, err := store.Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	want := bytes.Repeat([]byte{0x42}, 32)
	legacyPath := filepath.Join(configDir, "installation.secret")
	if err := os.WriteFile(legacyPath, []byte(base64.RawStdEncoding.EncodeToString(want)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := adoptLegacyInstallationSecret(ctx, database, configDir); err != nil {
		t.Fatal(err)
	}
	if err := database.EnsureGeneratedAppSecrets(ctx); err != nil {
		t.Fatal(err)
	}
	got, err := loadInstallationSecret(ctx, database, configDir)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("loaded installation secret = %x, err=%v", got, err)
	}
	if _, err := os.Lstat(legacyPath); !os.IsNotExist(err) {
		t.Fatalf("legacy secret file remains after database migration: %v", err)
	}
	row, err := database.AppSecret(ctx, "installation_secret")
	if err != nil || row.Value != base64.RawStdEncoding.EncodeToString(want) {
		t.Fatalf("database installation secret = %+v, err=%v", row, err)
	}
}

func TestInstallationSecretAdoptsLegacyKeyOverUnusedLocalDatabaseValue(t *testing.T) {
	ctx := context.Background()
	configDir := t.TempDir()
	database, err := store.Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := database.EnsureGeneratedAppSecrets(ctx); err != nil {
		t.Fatal(err)
	}
	want := bytes.Repeat([]byte{0x24}, 32)
	legacyPath := filepath.Join(configDir, "installation.secret")
	if err := os.WriteFile(legacyPath, []byte(base64.RawStdEncoding.EncodeToString(want)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := adoptLegacyInstallationSecret(ctx, database, configDir); err != nil {
		t.Fatal(err)
	}
	row, err := database.AppSecret(ctx, "installation_secret")
	if err != nil || row.Value != base64.RawStdEncoding.EncodeToString(want) || row.Version != 2 {
		t.Fatalf("adopted database installation secret = %+v, err=%v", row, err)
	}
	got, err := loadInstallationSecret(ctx, database, configDir)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("loaded installation secret = %x, err=%v", got, err)
	}
}

func TestInstallationSecretUsesDatabaseValueWithoutCreatingFile(t *testing.T) {
	ctx := context.Background()
	configDir := t.TempDir()
	database, err := store.Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := adoptLegacyInstallationSecret(ctx, database, configDir); err != nil {
		t.Fatal(err)
	}
	if err := database.EnsureGeneratedAppSecrets(ctx); err != nil {
		t.Fatal(err)
	}
	got, err := loadInstallationSecret(ctx, database, configDir)
	if err != nil || len(got) != 32 {
		t.Fatalf("loaded generated installation secret length=%d, err=%v", len(got), err)
	}
	if _, err := os.Lstat(filepath.Join(configDir, "installation.secret")); !os.IsNotExist(err) {
		t.Fatalf("database-only installation secret created a file: %v", err)
	}
}
