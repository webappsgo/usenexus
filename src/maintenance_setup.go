package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"

	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/common/i18n"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/paths"
	"github.com/webappsgo/usenexus/src/server/store"
)

func runMaintenanceSetup(name string, resolved paths.Paths, arguments []string, input io.Reader, output io.Writer, elevated, interactive bool) (resultErr error) {
	if len(arguments) != 0 {
		return errors.New(i18n.TranslateFormat(maintenanceHelpLanguage, "cli.setup_usage", map[string]string{"name": name}))
	}
	if !interactive || input == nil || output == nil {
		return errors.New(maintenanceMessage("setup_requires_tty"))
	}
	configFile, err := config.EnsureFile(resolved.Config)
	if err != nil {
		return err
	}
	cfg, err := config.Load(configFile)
	if err != nil {
		return err
	}
	databaseDSN := cfg.Database.URL
	if databaseDSN == "" {
		databaseDSN = cfg.Database.DSN
	}
	if strings.EqualFold(cfg.Database.Driver, "libsql") || strings.EqualFold(cfg.Database.Driver, "turso") || strings.HasPrefix(strings.ToLower(databaseDSN), "libsql://") || strings.HasPrefix(strings.ToLower(databaseDSN), "https://") {
		if databaseDSN == "" {
			return errors.New("libSQL requires a remote database URL")
		}
		if cfg.Database.Token != "" && !strings.Contains(databaseDSN, "authToken=") {
			separator := "?"
			if strings.Contains(databaseDSN, "?") {
				separator = "&"
			}
			databaseDSN += separator + "authToken=" + url.QueryEscape(cfg.Database.Token)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	database, err := store.Open(ctx, cfg.Database.Driver, databaseDSN, resolved.DB)
	if err != nil {
		return errors.New(maintenanceMessage("setup_database_open_failed"))
	}
	defer func() {
		if closeErr := database.Close(); closeErr != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close application database after setup recovery: %w", closeErr))
		}
	}()
	hasAdmin, err := database.HasAdmin(ctx)
	if err != nil {
		return errors.New(maintenanceMessage("setup_database_state_failed"))
	}
	prompt := bufio.NewReader(input)
	if !hasAdmin {
		_, _, token, err := config.EnsureSetupToken(resolved.Config)
		if err != nil {
			return err
		}
		if token == "" {
			return errors.New(maintenanceMessage("setup_initial_pending"))
		}
		_, err = fmt.Fprintf(output, "%s\n", i18n.TranslateFormat(maintenanceHelpLanguage, "cli.setup_initial_token", map[string]string{"token": token}))
		return err
	}
	if !elevated {
		return errors.New(maintenanceMessage("setup_requires_root"))
	}
	if _, err := fmt.Fprintln(output, maintenanceMessage("setup_scope_notice")); err != nil {
		return err
	}
	if _, err := io.WriteString(output, maintenanceMessage("setup_scope_prompt")); err != nil {
		return err
	}
	scopeLine, err := prompt.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	scope := strings.TrimSpace(scopeLine)
	if scope != "credentials" && scope != "mfa" {
		return errors.New(maintenanceMessage("setup_scope_invalid"))
	}
	confirmationText := "RECOVER CREDENTIALS"
	if scope == "mfa" {
		confirmationText = "RECOVER MFA"
	}
	if _, err := io.WriteString(output, i18n.TranslateFormat(maintenanceHelpLanguage, "cli.setup_confirm", map[string]string{"confirmation": confirmationText})); err != nil {
		return err
	}
	confirmation, err := prompt.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if strings.TrimSpace(confirmation) != confirmationText {
		return errors.New(maintenanceMessage("setup_confirmation_mismatch"))
	}
	if scope == "mfa" {
		admin, err := database.PrimaryAdmin(ctx)
		if err != nil {
			return errors.New(maintenanceMessage("setup_primary_admin_missing"))
		}
		if err := database.ResetPrimaryAdminMFA(ctx, admin.ID); err != nil {
			return fmt.Errorf("%s: %w", maintenanceMessage("setup_mfa_reset_failed"), err)
		}
		if err := recordMaintenanceAdminRecoveryAudit(resolved.Logs, cfg, admin.ID); err != nil {
			return fmt.Errorf("%s: %w", maintenanceMessage("setup_mfa_audit_failed"), err)
		}
		_, err = fmt.Fprintln(output, maintenanceMessage("setup_mfa_reset"))
		return err
	}
	if _, _, _, err := config.EnsureSetupToken(resolved.Config); err != nil {
		return err
	}
	token, err := config.RotateSetupTokenScope(resolved.Config, "credentials")
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintln(output, i18n.TranslateFormat(maintenanceHelpLanguage, "cli.setup_recovery_token", map[string]string{"token": token})); err != nil {
		return errors.New(maintenanceMessage("setup_recovery_display_failed"))
	}
	return nil
}

func maintenanceMessage(key string) string {
	return i18n.Translate(maintenanceHelpLanguage, "cli."+key)
}

func recordMaintenanceAdminRecoveryAudit(logDir string, cfg config.Config, adminID string) error {
	settings := cfg.Server.Logs.Audit
	options := audit.Options{
		Filename: settings.Filename, Group: settings.Group, Rotate: settings.Rotate, Keep: settings.Keep,
		Compress: config.EffectiveAuditLogCompression(cfg.Server.Logs.Defaults.Compress, settings.Compress),
		Enabled:  settings.Enabled, MaskUsernames: settings.MaskUsernames, IncludeUserAgent: settings.IncludeUserAgent,
		Events: map[string]bool{
			"authentication": settings.Events.Authentication, "configuration": settings.Events.Configuration,
			"security": settings.Events.Security, "tokens": settings.Events.Tokens, "users": settings.Events.Users,
			"backup": settings.Events.Backup, "server": settings.Events.Server, "cluster": settings.Events.Cluster,
			"token_usage": settings.Events.TokenUsage,
		},
	}
	writer, err := audit.OpenWithOptions(logDir, options, nil, nil)
	if err != nil {
		return err
	}
	appendErr := writer.Append(context.Background(), audit.Entry{
		Event: "admin.mfa_disabled", Category: "authentication", Severity: "warn",
		Actor: audit.Actor{Type: "system"}, Target: map[string]any{"type": "admin", "id": adminID},
		Details: map[string]any{"method": "operator_recovery"},
		Result:  "success", Source: "cli",
	})
	closeErr := writer.Close()
	return errors.Join(appendErr, closeErr)
}
