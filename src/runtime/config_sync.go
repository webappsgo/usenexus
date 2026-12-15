package runtime

import (
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"time"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/store"
)

func initializeConfigSync(ctx context.Context, database *store.Store, configPath, nodeID string) (store.ConfigSnapshot, error) {
	if !database.ConfigSyncEnabled() {
		return store.ConfigSnapshot{Values: map[string]store.ConfigValue{}}, nil
	}
	values, err := config.ReadMergedSharedConfigValues(configPath)
	if err != nil {
		return store.ConfigSnapshot{}, err
	}
	assets, err := config.ReadAssetValues(filepath.Dir(configPath))
	if err != nil {
		return store.ConfigSnapshot{}, err
	}
	for key, value := range assets {
		values[key] = value
	}
	if _, err := database.SeedConfigSync(ctx, values, nodeID); err != nil {
		return store.ConfigSnapshot{}, err
	}
	snapshot, err := database.LoadConfigSnapshot(ctx)
	if err != nil {
		return store.ConfigSnapshot{}, err
	}
	if err := config.WriteSharedAreaValues(configPath, configSnapshotValues(snapshot)); err != nil {
		return store.ConfigSnapshot{}, err
	}
	if err := config.WriteAssetValues(filepath.Dir(configPath), configSnapshotValues(snapshot)); err != nil {
		return store.ConfigSnapshot{}, err
	}
	return snapshot, nil
}

func configSnapshotValues(snapshot store.ConfigSnapshot) map[string]string {
	values := make(map[string]string, len(snapshot.Values))
	for key, value := range snapshot.Values {
		values[key] = value.Value
	}
	return values
}

func startConfigSync(ctx context.Context, database *store.Store, configPath, nodeID string, initial store.ConfigSnapshot, logger *slog.Logger) {
	if !database.ConfigSyncEnabled() {
		return
	}
	go func() {
		baseline := initial
		dirtyWhileUnavailable := false
		lastDriftSync := time.Now()
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			current, err := config.ReadMergedSharedConfigValues(configPath)
			if err != nil {
				logger.Warn("read shared configuration for sync", "error", err)
				continue
			}
			assets, err := config.ReadAssetValues(filepath.Dir(configPath))
			if err != nil {
				logger.Warn("read shared assets for sync", "error", err)
				continue
			}
			for key, value := range assets {
				current[key] = value
			}
			current = applyMissingAssetTombstones(current, baseline)
			snapshot, err := database.LoadConfigSnapshot(ctx)
			if err != nil {
				if sharedConfigDiffers(current, baseline) {
					dirtyWhileUnavailable = true
				}
				logger.Warn("load shared configuration database snapshot", "error", err)
				continue
			}
			if dirtyWhileUnavailable || snapshot.Version != baseline.Version {
				if err := config.WriteSharedAreaValues(configPath, configSnapshotValues(snapshot)); err != nil {
					logger.Error("restore shared configuration files from database", "error", err)
					continue
				}
				if err := config.WriteAssetValues(filepath.Dir(configPath), configSnapshotValues(snapshot)); err != nil {
					logger.Error("restore shared assets from database", "error", err)
					continue
				}
				baseline = snapshot
				dirtyWhileUnavailable = false
				lastDriftSync = time.Now()
				continue
			}
			if sharedConfigDiffers(current, baseline) {
				if err := database.WriteConfigChanges(ctx, baseline, current, "node:"+nodeID); err != nil {
					if errors.Is(err, store.ErrConfigConflict) {
						latest, loadErr := database.LoadConfigSnapshot(ctx)
						if loadErr == nil {
							if writeErr := config.WriteSharedAreaValues(configPath, configSnapshotValues(latest)); writeErr == nil {
								if assetErr := config.WriteAssetValues(filepath.Dir(configPath), configSnapshotValues(latest)); assetErr != nil {
									logger.Error("restore shared assets after config conflict", "error", assetErr)
									continue
								}
								baseline = latest
								lastDriftSync = time.Now()
								continue
							}
						}
					}
					logger.Warn("reject shared configuration file edit", "error", err)
					continue
				}
				updated, loadErr := database.LoadConfigSnapshot(ctx)
				if loadErr != nil {
					logger.Warn("reload shared configuration after file edit", "error", loadErr)
					continue
				}
				baseline = updated
				lastDriftSync = time.Now()
				continue
			}
			if time.Since(lastDriftSync) >= 5*time.Minute {
				if err := config.WriteSharedAreaValues(configPath, configSnapshotValues(snapshot)); err != nil {
					logger.Error("reconcile shared configuration files", "error", err)
					continue
				}
				if err := config.WriteAssetValues(filepath.Dir(configPath), configSnapshotValues(snapshot)); err != nil {
					logger.Error("reconcile shared assets", "error", err)
					continue
				}
				baseline = snapshot
				lastDriftSync = time.Now()
			}
		}
	}()
}

func applyMissingAssetTombstones(current map[string]string, baseline store.ConfigSnapshot) map[string]string {
	for key, value := range baseline.Values {
		if !strings.HasPrefix(key, "assets.") {
			continue
		}
		if _, exists := current[key]; exists {
			continue
		}
		if config.IsAssetTombstone(value.Value) {
			current[key] = value.Value
		} else {
			current[key] = config.AssetTombstoneValue()
		}
	}
	return current
}

func sharedConfigDiffers(current map[string]string, baseline store.ConfigSnapshot) bool {
	for key, value := range baseline.Values {
		if current[key] != value.Value {
			return true
		}
	}
	for key := range current {
		if _, exists := baseline.Values[key]; !exists {
			return true
		}
	}
	return false
}
