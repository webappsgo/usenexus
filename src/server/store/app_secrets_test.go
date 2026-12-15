package store

import (
	"context"
	"path/filepath"
	"testing"
)

func TestImportAppSecretsIfMissingPreservesExistingRows(t *testing.T) {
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
	if err := database.SetAppSecret(ctx, AppSecret{Name: "installation_secret", Value: "database-value", Version: 1}); err != nil {
		t.Fatal(err)
	}
	legacy := map[string]string{
		"installation_secret":           "legacy-value",
		"installation_secret_previous":  "previous-value",
		"encryption_key_previous_until": "2026-12-31T00:00:00Z",
	}
	if err := database.ImportAppSecretsIfMissing(ctx, legacy); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"installation_secret":           "database-value",
		"installation_secret_previous":  "previous-value",
		"encryption_key_previous_until": "2026-12-31T00:00:00Z",
	} {
		secret, err := database.AppSecret(ctx, name)
		if err != nil || secret.Value != want {
			t.Errorf("app secret %q = %q, %v; want %q", name, secret.Value, err, want)
		}
	}
}

func TestImportAppSecretsIfMissingRejectsEmptyValues(t *testing.T) {
	database := &Store{}
	if err := database.ImportAppSecretsIfMissing(context.Background(), map[string]string{"csrf_token_secret": ""}); err == nil {
		t.Fatal("empty legacy application secret was accepted")
	}
}
