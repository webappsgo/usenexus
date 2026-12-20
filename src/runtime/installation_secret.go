package runtime

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/store"
)

func adoptLegacyInstallationSecret(ctx context.Context, database *store.Store, configDir string) error {
	legacyKey, exists, err := config.ReadLegacyInstallationSecret(configDir)
	if err != nil || !exists {
		return err
	}
	current, err := database.AppSecret(ctx, "installation_secret")
	if errors.Is(err, sql.ErrNoRows) {
		return database.ImportAppSecretsIfMissing(ctx, map[string]string{
			"installation_secret": base64.RawStdEncoding.EncodeToString(legacyKey),
		})
	}
	if err != nil {
		return fmt.Errorf("read persisted installation secret: %w", err)
	}
	currentKey, decodeErr := decodeInstallationSecret(current.Value)
	if decodeErr == nil && subtle.ConstantTimeCompare(currentKey, legacyKey) == 1 {
		return nil
	}
	if database.ConfigSyncEnabled() {
		return errors.New("legacy node-local installation secret conflicts with the shared database secret; startup refused to protect encrypted data")
	}
	current.Value = base64.RawStdEncoding.EncodeToString(legacyKey)
	if current.Version < 1 {
		current.Version = 1
	} else {
		current.Version++
	}
	current.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	if err := database.SetAppSecret(ctx, current); err != nil {
		return fmt.Errorf("adopt legacy installation secret into the database: %w", err)
	}
	return nil
}

func loadInstallationSecret(ctx context.Context, database *store.Store, configDir string) ([]byte, error) {
	current, err := database.AppSecret(ctx, "installation_secret")
	if err != nil {
		return nil, fmt.Errorf("load database installation secret: %w", err)
	}
	key, err := decodeInstallationSecret(current.Value)
	if err != nil {
		return nil, err
	}
	legacyKey, exists, err := config.ReadLegacyInstallationSecret(configDir)
	if err != nil {
		return nil, err
	}
	if exists {
		if subtle.ConstantTimeCompare(legacyKey, key) != 1 {
			return nil, errors.New("legacy installation secret differs from the persisted database key; startup refused to protect encrypted data")
		}
		if err := config.RemoveLegacyInstallationSecret(configDir, key); err != nil {
			return nil, err
		}
	}
	return key, nil
}

func decodeInstallationSecret(value string) ([]byte, error) {
	key, err := base64.RawStdEncoding.DecodeString(value)
	if err != nil || len(key) != 32 {
		return nil, errors.New("database installation secret is invalid")
	}
	return key, nil
}
