package store

import (
	"context"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestSecurityKeyMetadataRoundTrip(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("close security settings store: %v", err)
		}
	})
	initial, err := db.SecurityKeyMetadata(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if initial.Fingerprint != "" || initial.Revoked || initial.KeyserversPublished == nil {
		t.Fatalf("unexpected initial metadata: %+v", initial)
	}
	rotated := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	want := SecurityKeyMetadata{Fingerprint: "0123456789ABCDEF", CreatedAt: time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC), ExpiresAt: time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC), LastRotatedAt: &rotated, KeyserversPublished: []string{"keys.openpgp.org"}, Revoked: true}
	if err := db.SaveSecurityKeyMetadata(ctx, want); err != nil {
		t.Fatal(err)
	}
	got, err := db.SecurityKeyMetadata(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("metadata = %+v, want %+v", got, want)
	}
}
