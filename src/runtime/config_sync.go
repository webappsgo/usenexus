package runtime

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/store"
)

func initializeConfigSync(ctx context.Context, database *store.Store, configPath, nodeID string) (store.ConfigSnapshot, store.SharedSecretSnapshot, error) {
	if !database.ConfigSyncEnabled() {
		return store.ConfigSnapshot{Values: map[string]store.ConfigValue{}}, store.SharedSecretSnapshot{Values: map[string]store.SharedSecret{}}, nil
	}
	values, err := config.ReadMergedSharedConfigValues(configPath)
	if err != nil {
		return store.ConfigSnapshot{}, store.SharedSecretSnapshot{}, err
	}
	assets, err := config.ReadAssetValues(filepath.Dir(configPath))
	if err != nil {
		return store.ConfigSnapshot{}, store.SharedSecretSnapshot{}, err
	}
	for key, value := range assets {
		values[key] = value
	}
	secretValues, err := config.ReadEncryptedSharedSecretValues(configPath)
	if err != nil {
		return store.ConfigSnapshot{}, store.SharedSecretSnapshot{}, err
	}
	if _, _, err := database.SeedClusterSync(ctx, values, secretValues, nodeID); err != nil {
		return store.ConfigSnapshot{}, store.SharedSecretSnapshot{}, err
	}
	snapshot, err := database.LoadConfigSnapshot(ctx)
	if err != nil {
		return store.ConfigSnapshot{}, store.SharedSecretSnapshot{}, err
	}
	if err := config.WriteSharedAreaValues(configPath, configSnapshotValues(snapshot)); err != nil {
		return store.ConfigSnapshot{}, store.SharedSecretSnapshot{}, err
	}
	if err := config.WriteAssetValues(filepath.Dir(configPath), configSnapshotValues(snapshot)); err != nil {
		return store.ConfigSnapshot{}, store.SharedSecretSnapshot{}, err
	}
	secretSnapshot, err := database.LoadSharedSecretSnapshot(ctx)
	if err != nil {
		return store.ConfigSnapshot{}, store.SharedSecretSnapshot{}, err
	}
	if handoff, ok := secretSnapshot.Values["server.security.encryption_key_rotation"]; ok {
		localVersion, versionErr := config.ReadEncryptionKeyVersion(configPath)
		if versionErr != nil {
			return store.ConfigSnapshot{}, store.SharedSecretSnapshot{}, versionErr
		}
		if handoff.Version > int64(localVersion) {
			if _, err := config.ApplyClusterEncryptionKeyHandoff(configPath, handoff.Value, handoff.Version, sharedSecretSnapshotValues(secretSnapshot)); err != nil {
				return store.ConfigSnapshot{}, store.SharedSecretSnapshot{}, err
			}
		}
	}
	plainSecrets, err := config.DecryptSharedSecretValues(configPath, sharedSecretSnapshotValues(secretSnapshot))
	if err != nil {
		return store.ConfigSnapshot{}, store.SharedSecretSnapshot{}, err
	}
	if err := config.WriteSharedSecretValues(configPath, plainSecrets); err != nil {
		return store.ConfigSnapshot{}, store.SharedSecretSnapshot{}, err
	}
	return snapshot, secretSnapshot, nil
}

func configSnapshotValues(snapshot store.ConfigSnapshot) map[string]string {
	values := make(map[string]string, len(snapshot.Values))
	for key, value := range snapshot.Values {
		values[key] = value.Value
	}
	return values
}

func sharedSecretSnapshotValues(snapshot store.SharedSecretSnapshot) map[string]string {
	values := make(map[string]string, len(snapshot.Values))
	for key, value := range snapshot.Values {
		if key == "server.security.encryption_key_rotation" {
			continue
		}
		values[key] = value.Value
	}
	return values
}

func startSharedSecretSync(ctx context.Context, database *store.Store, configPath, nodeID string, initial store.SharedSecretSnapshot, logger *slog.Logger, appendAudit func(context.Context, audit.Entry) error) {
	if !database.ConfigSyncEnabled() {
		return
	}
	go func() {
		baseline := initial
		baselinePlain, err := config.DecryptSharedSecretValues(configPath, sharedSecretSnapshotValues(baseline))
		if err != nil {
			logger.Error("decrypt initial shared secrets", "error", err)
			return
		}
		dirtyWhileUnavailable := false
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			current, encrypted, err := config.ReadSharedSecretState(configPath)
			if err != nil {
				logger.Warn("read shared secrets for sync", "error", err)
				continue
			}
			snapshot, err := database.LoadSharedSecretSnapshot(ctx)
			if err != nil {
				if !reflect.DeepEqual(current, baselinePlain) {
					dirtyWhileUnavailable = true
				}
				logger.Warn("load shared secrets database snapshot", "error", err)
				continue
			}
			if dirtyWhileUnavailable || snapshot.Version != baseline.Version {
				if !reflect.DeepEqual(current, baselinePlain) {
					logger.Warn("discard local shared secret changes in favor of the database version", "node_id", nodeID, "database_version", snapshot.Version, "previous_version", baseline.Version)
				}
				if err := applySharedSecretSnapshot(configPath, snapshot); err != nil {
					logger.Error("restore shared secrets from database", "error", err)
					continue
				}
				baseline = snapshot
				baselinePlain, err = config.DecryptSharedSecretValues(configPath, sharedSecretSnapshotValues(baseline))
				if err != nil {
					logger.Error("decrypt refreshed shared secrets", "error", err)
					continue
				}
				dirtyWhileUnavailable = false
				continue
			}
			if reflect.DeepEqual(current, baselinePlain) {
				continue
			}
			updates := make(map[string]string)
			deletes := make([]string, 0)
			for key, value := range current {
				if baselinePlain[key] != value {
					updates[key] = encrypted[key]
				}
			}
			for key := range baselinePlain {
				if _, exists := current[key]; !exists {
					deletes = append(deletes, key)
				}
			}
			if err := database.WriteSharedSecretChanges(ctx, baseline, updates, deletes, nodeID); err != nil {
				if errors.Is(err, store.ErrSecretConflict) {
					logger.Warn("discard conflicting shared secret changes", "node_id", nodeID)
					latest, loadErr := database.LoadSharedSecretSnapshot(ctx)
					if loadErr == nil {
						if writeErr := applySharedSecretSnapshot(configPath, latest); writeErr == nil {
							baseline = latest
							baselinePlain, loadErr = config.DecryptSharedSecretValues(configPath, sharedSecretSnapshotValues(latest))
						}
					}
					if loadErr != nil {
						logger.Error("resolve shared secret conflict", "error", loadErr)
					}
					continue
				}
				logger.Warn("write shared secrets to database", "error", err)
				continue
			}
			updated, err := database.LoadSharedSecretSnapshot(ctx)
			if err != nil {
				logger.Warn("reload shared secrets after local change", "error", err)
				continue
			}
			for key := range updates {
				writeSharedSecretAudit(ctx, appendAudit, nodeID, key, logger)
			}
			for _, key := range deletes {
				writeSharedSecretAudit(ctx, appendAudit, nodeID, key, logger)
			}
			baseline = updated
			baselinePlain, err = config.DecryptSharedSecretValues(configPath, sharedSecretSnapshotValues(baseline))
			if err != nil {
				logger.Error("decrypt shared secrets after local change", "error", err)
				continue
			}
		}
	}()
}

func applySharedSecretSnapshot(configPath string, snapshot store.SharedSecretSnapshot) error {
	if handoff, ok := snapshot.Values["server.security.encryption_key_rotation"]; ok {
		localVersion, err := config.ReadEncryptionKeyVersion(configPath)
		if err != nil {
			return err
		}
		if handoff.Version > int64(localVersion) {
			_, err := config.ApplyClusterEncryptionKeyHandoff(configPath, handoff.Value, handoff.Version, sharedSecretSnapshotValues(snapshot))
			return err
		}
	}
	plain, err := config.DecryptSharedSecretValues(configPath, sharedSecretSnapshotValues(snapshot))
	if err != nil {
		return err
	}
	return config.WriteSharedSecretValues(configPath, plain)
}

func writeSharedSecretAudit(ctx context.Context, appendAudit func(context.Context, audit.Entry) error, nodeID, key string, logger *slog.Logger) {
	if appendAudit == nil {
		return
	}
	entry := audit.Entry{Event: "config.secret_changed", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "node", ID: nodeID}, Target: map[string]any{"type": "config", "id": key}, Details: map[string]any{"key": key, "node": nodeID}, Result: "success", NodeID: nodeID}
	if err := appendAudit(ctx, entry); err != nil {
		logger.Error("record shared secret change", "key", key, "error", err)
	}
}

func startClusterHeartbeat(ctx context.Context, database *store.Store, configPath, nodeID, displayName, publicURL, version, commitID string, logger *slog.Logger) {
	if !database.ConfigSyncEnabled() || strings.TrimSpace(nodeID) == "" {
		return
	}
	hostname, err := os.Hostname()
	if err != nil || strings.TrimSpace(hostname) == "" {
		hostname = nodeID
	}
	refresh := func() {
		keyVersion, err := config.ReadEncryptionKeyVersion(configPath)
		if err != nil {
			logger.Error("read encryption key version for cluster heartbeat", "error", err)
			return
		}
		now := time.Now().UTC()
		node := store.ClusterNode{ID: nodeID, DisplayName: displayName, Hostname: hostname, PublicURL: publicURL, Version: version, CommitHash: commitID, Status: "healthy", LastHeartbeat: now, EncryptionKeyVersion: keyVersion}
		if err := database.RefreshClusterNodeHeartbeat(ctx, node, now); err != nil {
			logger.Warn("refresh cluster node heartbeat", "node_id", nodeID, "error", err)
			return
		}
		if _, err := database.RetireClusterEncryptionKeyHandoff(ctx, now); err != nil {
			logger.Warn("retire acknowledged cluster encryption key handoff", "node_id", nodeID, "error", err)
		}
	}
	refresh()
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				refresh()
			}
		}
	}()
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
