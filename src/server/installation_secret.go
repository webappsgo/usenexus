package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/webappsgo/usenexus/src/server/service"
)

type installationKeyMaterial struct {
	key []byte
}

func (a *App) installationSecret() []byte {
	if material := a.installationKeyState.Load(); material != nil {
		return material.key
	}
	return a.installationKey
}

func (a *App) setInstallationSecret(key []byte) {
	a.installationKeyState.Store(&installationKeyMaterial{key: append([]byte(nil), key...)})
}

func (a *App) installationSecretMACMatches(message, signature []byte) bool {
	if len(signature) == 0 || len(signature) > sha256.Size {
		return false
	}
	keys := make([][]byte, 0, 2)
	currentKey := a.installationSecret()
	if len(currentKey) == 32 {
		keys = append(keys, append([]byte(nil), currentKey...))
	}
	if a.Store != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		previous, err := a.Store.PreviousAppSecret(ctx, "installation_secret", time.Now())
		if err == nil {
			if key, decodeErr := base64.RawStdEncoding.DecodeString(previous.Value); decodeErr == nil && len(key) == 32 {
				keys = append(keys, key)
			}
		}
	}
	valid := false
	for _, key := range keys {
		mac := hmac.New(sha256.New, key)
		_, _ = mac.Write(message)
		sum := mac.Sum(nil)
		valid = hmac.Equal(signature, sum[:len(signature)]) || valid
		clear(key)
	}
	return valid
}

// decryptInstallationSecret accepts the current installation secret first and
// the persisted previous secret only while its configured grace period remains.
func (a *App) decryptInstallationSecret(ctx context.Context, ciphertext []byte) ([]byte, bool, error) {
	plaintext, err := service.DecryptSecret(a.installationSecret(), ciphertext)
	if err == nil {
		return plaintext, false, nil
	}
	if a.Store == nil {
		return nil, false, err
	}
	previous, previousErr := a.Store.PreviousAppSecret(ctx, "installation_secret", time.Now())
	if previousErr != nil {
		return nil, false, err
	}
	previousKey, decodeErr := base64.RawStdEncoding.DecodeString(previous.Value)
	if decodeErr != nil || len(previousKey) != 32 {
		return nil, false, fmt.Errorf("previous installation secret is malformed")
	}
	defer clear(previousKey)
	plaintext, previousErr = service.DecryptSecret(previousKey, ciphertext)
	if previousErr != nil {
		return nil, false, errors.Join(err, fmt.Errorf("previous installation secret decryption failed: %w", previousErr))
	}
	return plaintext, true, nil
}
