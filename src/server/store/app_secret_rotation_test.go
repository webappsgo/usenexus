package store

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"
)

func TestBeginAppSecretRotationPersistsIntentAndGraceRowsAtomically(t *testing.T) {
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
	if err := database.EnsureGeneratedAppSecrets(ctx); err != nil {
		t.Fatal(err)
	}
	current, err := database.AppSecret(ctx, "installation_secret")
	if err != nil {
		t.Fatal(err)
	}
	replacement := base64.RawStdEncoding.EncodeToString(make([]byte, 32))
	if replacement == current.Value {
		replacement = base64.RawStdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	}
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	if err := database.BeginAppSecretRotation(ctx, "installation_secret", replacement, "admin:7", "planned installation secret replacement", "192.0.2.8", now); err != nil {
		t.Fatal(err)
	}
	rotated, err := database.AppSecret(ctx, "installation_secret")
	if err != nil || rotated.Value != replacement || rotated.Version != current.Version+1 {
		t.Fatalf("rotated current secret = %+v, err=%v", rotated, err)
	}
	previous, err := database.AppSecret(ctx, "installation_secret_previous")
	if err != nil || previous.Value != current.Value || previous.Version != current.Version {
		t.Fatalf("previous secret = %+v, err=%v", previous, err)
	}
	until, err := database.AppSecret(ctx, "installation_secret_previous_until")
	if err != nil || until.Value != now.Add(7*24*time.Hour).Format(time.RFC3339Nano) {
		t.Fatalf("previous secret grace deadline = %+v, err=%v", until, err)
	}
	auditRow, err := database.AppSecret(ctx, "installation_secret_rotation_audit")
	if err != nil {
		t.Fatalf("rotation audit intent is missing: %v", err)
	}
	var intent AppSecretRotationIntent
	if err := json.Unmarshal([]byte(auditRow.Value), &intent); err != nil {
		t.Fatal(err)
	}
	if intent.Actor != "admin:7" || intent.Source != "192.0.2.8" || intent.Reason != "planned installation secret replacement" || intent.StartedAt != now.Format(time.RFC3339Nano) {
		t.Fatalf("rotation intent = %+v", intent)
	}
	state, err := database.AppSecretRotationState(ctx, "installation_secret")
	if err != nil {
		t.Fatalf("load rotation state: %v", err)
	}
	if state.Current.Version != current.Version+1 || state.Previous.Value != current.Value || !state.PreviousUntil.Equal(now.Add(7*24*time.Hour)) || state.Intent.Actor != intent.Actor {
		t.Fatalf("loaded rotation state = %+v", state)
	}
	if err := database.BeginAppSecretRotation(ctx, "installation_secret", current.Value, "admin:7", "second replacement attempt", "192.0.2.8", now.Add(time.Minute)); err == nil {
		t.Fatal("second rotation was allowed while the previous key was active")
	}
	unchanged, err := database.AppSecret(ctx, "installation_secret")
	if err != nil || unchanged.Value != replacement || unchanged.Version != current.Version+1 {
		t.Fatalf("failed second rotation changed the current secret: %+v, err=%v", unchanged, err)
	}
}

func TestBeginAppSecretRotationRejectsUnsupportedAndMalformedInputs(t *testing.T) {
	database := &Store{}
	for _, test := range []struct {
		name        string
		replacement string
		actor       string
		reason      string
		source      string
	}{
		{name: "encryption_key", replacement: base64.RawStdEncoding.EncodeToString(make([]byte, 32)), actor: "admin:1", reason: "planned replacement", source: "local"},
		{name: "installation_secret", replacement: "malformed", actor: "admin:1", reason: "planned replacement", source: "local"},
		{name: "installation_secret", replacement: base64.RawStdEncoding.EncodeToString(make([]byte, 32)), actor: "admin:1", reason: "short", source: "local"},
	} {
		if err := database.BeginAppSecretRotation(context.Background(), test.name, test.replacement, test.actor, test.reason, test.source, time.Now()); err == nil {
			t.Errorf("invalid rotation input was accepted: %+v", test)
		}
	}
}

func TestAppSecretRotationStateRejectsIncompleteRecoveryState(t *testing.T) {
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
	if err := database.EnsureGeneratedAppSecrets(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := database.AppSecretRotationState(ctx, "installation_secret"); err == nil {
		t.Fatal("rotation state without previous-key rows was accepted")
	}
	current, err := database.AppSecret(ctx, "installation_secret")
	if err != nil {
		t.Fatal(err)
	}
	replacement := base64.RawStdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	if replacement == current.Value {
		replacement = base64.RawStdEncoding.EncodeToString([]byte("abcdef0123456789abcdef0123456789"))
	}
	if err := database.BeginAppSecretRotation(ctx, "installation_secret", replacement, "admin:7", "planned installation secret replacement", "local", time.Now()); err != nil {
		t.Fatal(err)
	}
	until, err := database.AppSecret(ctx, "installation_secret_previous_until")
	if err != nil {
		t.Fatal(err)
	}
	until.Value = "not-a-timestamp"
	if err := database.SetAppSecret(ctx, until); err != nil {
		t.Fatal(err)
	}
	if _, err := database.AppSecretRotationState(ctx, "installation_secret"); err == nil {
		t.Fatal("rotation state with a malformed grace deadline was accepted")
	}
}
