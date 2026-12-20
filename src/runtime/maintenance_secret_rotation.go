package runtime

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"

	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/logdelivery"
	"github.com/webappsgo/usenexus/src/server"
	"github.com/webappsgo/usenexus/src/server/store"
)

// RotateSecret runs the shared secret rotation service without opening network listeners.
func RotateSecret(ctx context.Context, options Options, name, actor, reason string) (resultErr error) {
	if options.ConfigDir == "" || options.DataDir == "" || options.DatabasePath == "" || options.LogDir == "" {
		return errors.New("configuration, data, database, and log paths are required for secret rotation")
	}
	if name != "installation_secret" && name != "encryption_key" {
		return fmt.Errorf("secret %q cannot be rotated by this maintenance command", name)
	}
	configPath := filepath.Join(options.ConfigDir, "server.yml")
	cfg, err := config.Load(configPath)
	if err != nil {
		return fmt.Errorf("load server configuration: %w", err)
	}
	database, err := store.OpenConfigured(ctx, cfg, options.ConfigDir, options.DatabasePath)
	if err != nil {
		return fmt.Errorf("open configured database: %w", err)
	}
	defer func() {
		if err := database.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close configured database: %w", err))
		}
	}()
	key, err := loadInstallationSecret(ctx, database, options.ConfigDir)
	if err != nil {
		return fmt.Errorf("load installation secret: %w", err)
	}
	defer clear(key)
	logger := options.Logger
	if logger == nil {
		logger = slog.Default()
	}
	app := server.New(cfg, database, logger, "", "", key)
	app.ConfigPath = configPath
	app.DataDir = options.DataDir
	app.LogDir = options.LogDir
	auditConfig := cfg.Server.Logs.Audit
	auditOptions := audit.Options{Filename: auditConfig.Filename, Secrets: logdelivery.SecretValues(cfg), Group: auditConfig.Group, SystemMode: options.SystemMode, Rotate: auditConfig.Rotate, Keep: auditConfig.Keep, Compress: config.EffectiveAuditLogCompression(cfg.Server.Logs.Defaults.Compress, auditConfig.Compress), Enabled: auditConfig.Enabled, MaskUsernames: auditConfig.MaskUsernames, IncludeUserAgent: auditConfig.IncludeUserAgent, Events: map[string]bool{
		"authentication": auditConfig.Events.Authentication, "configuration": auditConfig.Events.Configuration, "security": auditConfig.Events.Security, "tokens": auditConfig.Events.Tokens, "users": auditConfig.Events.Users, "backup": auditConfig.Events.Backup, "server": auditConfig.Events.Server, "cluster": auditConfig.Events.Cluster, "token_usage": auditConfig.Events.TokenUsage,
	}}
	auditLog, err := audit.OpenWithOptions(options.LogDir, auditOptions, nil, nil)
	if err != nil {
		return fmt.Errorf("open audit log: %w", err)
	}
	defer func() {
		if err := auditLog.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close audit log: %w", err))
		}
	}()
	app.SetAuditLogger(auditLog)
	if name == "installation_secret" {
		return app.RotateInstallationSecret(ctx, actor, reason, "local")
	}
	return app.RotateEncryptionKey(ctx, actor, reason, "local")
}

// RotateInstallationSecret preserves the installation-secret maintenance API.
func RotateInstallationSecret(ctx context.Context, options Options, actor, reason string) error {
	return RotateSecret(ctx, options, "installation_secret", actor, reason)
}
