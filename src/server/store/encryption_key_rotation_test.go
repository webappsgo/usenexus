package store

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBeginAndRetireEncryptionKeyRotation(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	wrapped := "enc:v1:" + base64.StdEncoding.EncodeToString(make([]byte, 40))
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	if err := database.BeginEncryptionKeyRotation(ctx, wrapped, 2, "admin:7", "planned encryption key replacement", "192.0.2.8", now); err != nil {
		t.Fatal(err)
	}
	state, err := database.EncryptionKeyRotationState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if state.PreviousWrapped != wrapped || !state.PreviousUntil.Equal(now.Add(30*24*time.Hour)) || !state.HasIntent {
		t.Fatalf("rotation state = %+v", state)
	}
	if state.Intent.Actor != "admin:7" || state.Intent.Source != "192.0.2.8" || state.Intent.Reason != "planned encryption key replacement" {
		t.Fatalf("rotation intent = %+v", state.Intent)
	}
	rotatedAt, err := database.AppSecret(ctx, "encryption_key_rotated_at")
	if err != nil || rotatedAt.Value != now.Format(time.RFC3339Nano) {
		t.Fatalf("last rotation timestamp = %+v, err=%v", rotatedAt, err)
	}
	stored, err := database.AppSecret(ctx, "encryption_key_previous")
	if err != nil || stored.Value == "" || strings.Contains(stored.Value, "previous-key-plaintext") {
		t.Fatalf("previous key row = %+v, err=%v", stored, err)
	}
	intentRow, err := database.AppSecret(ctx, "encryption_key_rotation_audit")
	if err != nil {
		t.Fatal(err)
	}
	var intent AppSecretRotationIntent
	if err := json.Unmarshal([]byte(intentRow.Value), &intent); err != nil {
		t.Fatal(err)
	}
	if err := database.RetireEncryptionKeyRotation(ctx, now.Add(29*24*time.Hour)); err == nil {
		t.Fatal("rotation retired before grace deadline")
	}
	if err := database.RetireEncryptionKeyRotation(ctx, now.Add(30*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := database.AppSecret(ctx, "encryption_key_previous"); err == nil {
		t.Fatal("previous encryption key remains after retirement")
	}
	if rotatedAt, err := database.AppSecret(ctx, "encryption_key_rotated_at"); err != nil || rotatedAt.Value != now.Format(time.RFC3339Nano) {
		t.Fatalf("last rotation timestamp was not retained: %+v, err=%v", rotatedAt, err)
	}
	if err := database.BeginEncryptionKeyRotation(ctx, wrapped, 2, "admin:7", "another encryption key replacement", "192.0.2.8", now); err != nil {
		t.Fatalf("new rotation was blocked after retirement: %v", err)
	}
}

func TestBeginEncryptionKeyRotationRejectsMalformedInputs(t *testing.T) {
	database := &Store{}
	for _, test := range []struct {
		wrapped string
		version int
		reason  string
	}{
		{wrapped: "not-wrapped", version: 2, reason: "valid reason length"},
		{wrapped: "enc:v1:" + base64.StdEncoding.EncodeToString(make([]byte, 4)), version: 2, reason: "valid reason length"},
		{wrapped: "enc:v1:" + base64.StdEncoding.EncodeToString(make([]byte, 40)), version: 1, reason: "valid reason length"},
		{wrapped: "enc:v1:" + base64.StdEncoding.EncodeToString(make([]byte, 40)), version: 2, reason: "short"},
	} {
		if err := database.BeginEncryptionKeyRotation(context.Background(), test.wrapped, test.version, "admin:1", test.reason, "local", time.Now()); err == nil {
			t.Errorf("malformed rotation input was accepted: %+v", test)
		}
	}
}
