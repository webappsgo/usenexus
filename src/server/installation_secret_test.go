package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestDecryptInstallationSecretUsesPreviousValueOnlyDuringGrace(t *testing.T) {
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
	replacement := base64.RawStdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	if replacement == current.Value {
		replacement = base64.RawStdEncoding.EncodeToString([]byte("abcdef0123456789abcdef0123456789"))
	}
	if err := database.BeginAppSecretRotation(ctx, "installation_secret", replacement, "admin:1", "planned installation key rotation", "local", time.Now()); err != nil {
		t.Fatal(err)
	}
	ciphertext, err := service.EncryptSecret(previousKey, []byte("preserved ciphertext"))
	if err != nil {
		t.Fatal(err)
	}
	app := &App{Store: database}
	app.installationKey, err = base64.RawStdEncoding.DecodeString(replacement)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(app.installationKey)
	plaintext, usedPrevious, err := app.decryptInstallationSecret(ctx, ciphertext)
	if err != nil || !usedPrevious || string(plaintext) != "preserved ciphertext" {
		t.Fatalf("previous-key grace read = %q, previous=%t, err=%v", plaintext, usedPrevious, err)
	}
	message := []byte("in-flight signed link")
	mac := hmac.New(sha256.New, previousKey)
	_, _ = mac.Write(message)
	if !app.installationSecretMACMatches(message, mac.Sum(nil)) {
		t.Fatal("previous installation secret did not validate an in-flight HMAC")
	}
	window := time.Now().Unix() / securityIDWindowSeconds
	mac.Reset()
	_, _ = mac.Write([]byte(strconv.FormatInt(window, 10)))
	securityID := hex.EncodeToString(mac.Sum(nil))[:16]
	if acceptedWindow, ok := app.validSecurityID(securityID, time.Now()); !ok || acceptedWindow != window {
		t.Fatalf("previous installation secret security ID accepted=%t window=%d", ok, acceptedWindow)
	}

	deadline, err := database.AppSecret(ctx, "installation_secret_previous_until")
	if err != nil {
		t.Fatal(err)
	}
	deadline.Value = time.Now().Add(-time.Second).UTC().Format(time.RFC3339Nano)
	if err := database.SetAppSecret(ctx, deadline); err != nil {
		t.Fatal(err)
	}
	if _, _, err := app.decryptInstallationSecret(ctx, ciphertext); err == nil {
		t.Fatal("previous installation secret decrypted data after its grace deadline")
	}
	messageMAC := hmac.New(sha256.New, previousKey)
	_, _ = messageMAC.Write(message)
	if app.installationSecretMACMatches(message, messageMAC.Sum(nil)) {
		t.Fatal("previous installation secret validated an HMAC after its grace deadline")
	}
	if _, ok := app.validSecurityID(securityID, time.Now()); ok {
		t.Fatal("previous installation secret security ID remained valid after its grace deadline")
	}
}
