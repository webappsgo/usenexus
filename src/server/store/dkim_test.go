package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestDKIMKeyAndDomainLifecycle(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "dkim.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})
	for _, id := range []string{"key-a", "key-b"} {
		if err := db.CreateDKIMSigningKey(ctx, DKIMSigningKeyRecord{ID: id, Algorithm: "rsa", PublicKey: "cHVibGlj", PrivateKeyCiphertext: []byte("ciphertext"), CreatedAt: time.Now().UTC()}); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.SaveDKIMDomain(ctx, DKIMDomainRecord{Domain: "example.test", KeyID: "key-a", Selector: "first", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveDKIMDomain(ctx, DKIMDomainRecord{Domain: "example.test", KeyID: "key-b", Selector: "second", Enabled: true, PreviousKeyID: "key-a", PreviousSelector: "first", OverlapUntil: ptrTime(time.Now().UTC().Add(time.Hour))}); err != nil {
		t.Fatal(err)
	}
	domains, err := db.ListDKIMDomains(ctx)
	if err != nil || len(domains) != 1 || domains[0].KeyID != "key-b" || domains[0].PreviousKeyID != "key-a" || domains[0].OverlapUntil == nil {
		t.Fatalf("domain assignments = %+v, %v", domains, err)
	}
	if err := db.DeleteDKIMSigningKey(ctx, "key-a"); err == nil {
		t.Fatal("deleted key still referenced by overlap")
	}
	if err := db.DeleteDKIMDomain(ctx, "example.test"); err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteDKIMSigningKey(ctx, "key-a"); err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteDKIMSigningKey(ctx, "missing"); err == nil {
		t.Fatal("deleting missing key unexpectedly succeeded")
	}
}

func ptrTime(value time.Time) *time.Time { return &value }
