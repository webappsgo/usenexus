package server

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"path/filepath"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestLoadActiveDKIMSigningKeysUsesCurrentKeyDuringRotation(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "dkim.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})
	installationKey := make([]byte, 32)
	if _, err := rand.Read(installationKey); err != nil {
		t.Fatal(err)
	}
	app := &App{Store: db, installationKey: installationKey}
	for _, id := range []string{"current", "previous"} {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		privateDER, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		ciphertext, err := service.EncryptSecret(installationKey, privateDER)
		clear(privateDER)
		if err != nil {
			t.Fatal(err)
		}
		publicDER := x509.MarshalPKCS1PublicKey(&key.PublicKey)
		if err := db.CreateDKIMSigningKey(ctx, store.DKIMSigningKeyRecord{
			ID: id, Algorithm: "rsa", PublicKey: base64.StdEncoding.EncodeToString(publicDER),
			PrivateKeyCiphertext: ciphertext, CreatedAt: time.Now().UTC(),
		}); err != nil {
			t.Fatal(err)
		}
		clear(ciphertext)
	}
	overlapUntil := time.Now().UTC().Add(24 * time.Hour)
	if err := db.SaveDKIMDomain(ctx, store.DKIMDomainRecord{
		Domain: "example.test", KeyID: "current", Selector: "new", Enabled: true,
		PreviousKeyID: "previous", PreviousSelector: "old", OverlapUntil: &overlapUntil,
	}); err != nil {
		t.Fatal(err)
	}

	keys, err := app.LoadActiveDKIMSigningKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 || keys[0].Domain != "example.test" || keys[0].Selector != "new" {
		t.Fatalf("active signing keys during overlap = %+v", keys)
	}
}
