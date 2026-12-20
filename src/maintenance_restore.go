package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/webappsgo/usenexus/src/audit"
	"golang.org/x/term"

	"github.com/webappsgo/usenexus/src/backup"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/paths"
	"github.com/webappsgo/usenexus/src/server/service"
)

type restorePrompt struct {
	input        *bufio.Reader
	output       io.Writer
	readPassword func() ([]byte, error)
}

type restoreFileChange struct {
	target    string
	backup    string
	staged    string
	installed bool
}

func runMaintenanceRestore(name string, resolved paths.Paths, arguments []string, elevated, interactive bool) error {
	return runMaintenanceRestoreWith(name, resolved, arguments, elevated, interactive, os.Stdin, os.Stdout, func() ([]byte, error) {
		return term.ReadPassword(int(os.Stdin.Fd()))
	})
}

func runMaintenanceRestoreWith(name string, resolved paths.Paths, arguments []string, elevated, interactive bool, input io.Reader, output io.Writer, readPassword func() ([]byte, error)) error {
	if len(arguments) > 1 {
		return fmt.Errorf("usage: %s --maintenance restore [backup-file]", name)
	}
	if !interactive || input == nil || output == nil || readPassword == nil {
		return errors.New("restore requires an interactive terminal for authorization and typed confirmation")
	}
	prompts := restorePrompt{input: bufio.NewReader(input), output: output, readPassword: readPassword}
	configPath := filepath.Join(resolved.Config, "server.yml")
	current := config.Default()
	if info, err := os.Stat(configPath); err == nil && info.Mode().IsRegular() {
		current, err = config.Load(configPath)
		if err != nil {
			return fmt.Errorf("load current configuration for restore authorization: %w", err)
		}
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect current configuration: %w", err)
	}
	if err := authorizeMaintenanceRestore(current, resolved, elevated, &prompts); err != nil {
		return err
	}
	confirmation, err := prompts.line("Type RESTORE to confirm: ")
	if err != nil {
		return fmt.Errorf("read restore confirmation: %w", err)
	}
	if confirmation != "RESTORE" {
		return errors.New("restore confirmation must be exactly RESTORE; no files were changed")
	}
	filename := ""
	if len(arguments) == 1 {
		filename = arguments[0]
	} else {
		filename, err = backup.SelectNewestFull(resolved.Backup, name)
		if err != nil {
			return fmt.Errorf("select newest full backup: %w", err)
		}
	}
	password := ""
	if strings.HasSuffix(filename, ".enc") {
		password = os.Getenv(strings.ToUpper(name) + "_BACKUP_PASSWORD")
		if password == "" {
			password, err = prompts.secret("Enter backup password: ")
			if err != nil {
				return fmt.Errorf("read backup password: %w", err)
			}
			if password == "" {
				return errors.New("encrypted backup password is required")
			}
		}
	}
	scheduledPassword := ""
	if strings.HasSuffix(filename, ".enc") {
		scheduledPassword = os.Getenv(strings.ToUpper(name) + "_BACKUP_PASSWORD_NEW")
		if scheduledPassword == "" {
			scheduledPassword, err = prompts.secret("Enter new scheduled backup password: ")
			if err != nil {
				return fmt.Errorf("read new scheduled backup password: %w", err)
			}
			confirmation, confirmErr := prompts.secret("Confirm new scheduled backup password: ")
			if confirmErr != nil {
				return fmt.Errorf("read new scheduled backup password confirmation: %w", confirmErr)
			}
			if scheduledPassword != confirmation {
				return errors.New("scheduled backup passwords do not match; no files were changed")
			}
		}
	}
	result, err := backup.RestoreApplication(context.Background(), backup.ApplicationRestoreRequest{
		ProjectOrg: "webappsgo", Paths: resolved, Project: name, Version: Version,
		Filename: filename, BackupPassword: password, NewScheduledPassword: scheduledPassword,
		CurrentOperatorToken: current.Server.OperatorToken, CurrentConfig: current,
	})
	if err != nil {
		return err
	}
	if err := recordMaintenanceRestoreAudit(resolved.Logs, current, elevated, filename); err != nil {
		return fmt.Errorf("backup restored successfully but audit recording failed: %w", err)
	}
	if result.VersionMismatch {
		if _, err := fmt.Fprintf(output, "Warning: backup version %s differs from running version %s; restored data will be migrated on next start.\n", result.BackupVersion, Version); err != nil {
			return fmt.Errorf("write backup version warning: %w", err)
		}
	}
	if result.NewOperatorToken != "" {
		_, _ = fmt.Fprintf(output, "New server operator token (save it now): %s\n", result.NewOperatorToken)
	}
	_, _ = fmt.Fprintln(output, "Backup restored successfully. Restart the server to load the restored configuration.")
	return nil
}

func recordMaintenanceRestoreAudit(logDir string, cfg config.Config, systemMode bool, filename string) error {
	settings := cfg.Server.Logs.Audit
	options := audit.Options{
		Filename: settings.Filename, Group: settings.Group, SystemMode: systemMode,
		Rotate: settings.Rotate, Keep: settings.Keep, Compress: config.EffectiveAuditLogCompression(cfg.Server.Logs.Defaults.Compress, settings.Compress),
		Enabled: settings.Enabled, MaskUsernames: settings.MaskUsernames,
		IncludeUserAgent: settings.IncludeUserAgent,
		Events: map[string]bool{
			"authentication": settings.Events.Authentication, "configuration": settings.Events.Configuration,
			"security": settings.Events.Security, "tokens": settings.Events.Tokens,
			"users": settings.Events.Users, "backup": settings.Events.Backup,
			"server": settings.Events.Server, "cluster": settings.Events.Cluster,
			"token_usage": settings.Events.TokenUsage,
		},
	}
	writer, err := audit.OpenWithOptions(logDir, options, nil, nil)
	if err != nil {
		return fmt.Errorf("open audit log: %w", err)
	}
	appendErr := writer.Append(context.Background(), audit.Entry{
		Event: "backup.restored", Category: "backup", Severity: "info",
		Actor:   audit.Actor{Type: "system"},
		Details: map[string]any{"filename": filepath.Base(filename), "restored_by": "cli"},
		Result:  "success", Source: "cli",
	})
	closeErr := writer.Close()
	if appendErr != nil {
		return fmt.Errorf("append restore event: %w", appendErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close audit log: %w", closeErr)
	}
	return nil
}

func authorizeMaintenanceRestore(cfg config.Config, resolved paths.Paths, elevated bool, prompts *restorePrompt) (resultErr error) {
	if elevated {
		return nil
	}
	if (strings.EqualFold(cfg.Database.Driver, "sqlite") || cfg.Database.Driver == "") && databaseFilesEmpty(filepath.Join(resolved.DB, "server.db"), filepath.Join(resolved.DB, "users.db")) {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	database, err := openConfiguredStore(ctx, cfg, resolved.Config, resolved.DB)
	if err != nil {
		return errors.New("restore requires root or valid administrator credentials")
	}
	defer func() {
		if closeErr := database.Close(); closeErr != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close application database after restore authorization: %w", closeErr))
		}
	}()
	hasAdmin, err := database.HasAdmin(ctx)
	if err != nil {
		return errors.New("restore requires root or valid administrator credentials")
	}
	if !hasAdmin {
		return nil
	}
	username, err := prompts.line("Administrator username: ")
	if err != nil {
		return errors.New("restore requires valid administrator credentials")
	}
	password, err := prompts.secret("Administrator password: ")
	if err != nil {
		return errors.New("restore requires valid administrator credentials")
	}
	admin, err := database.AdminByUsername(ctx, username)
	if err != nil || admin.Disabled || !service.VerifyPassword(admin.PasswordHash, password) {
		return errors.New("restore requires valid administrator credentials")
	}
	return nil
}

func databaseFilesEmpty(files ...string) bool {
	for _, filename := range files {
		info, err := os.Stat(filename)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || info.Size() > 0 {
			return false
		}
	}
	return true
}

func (p *restorePrompt) line(message string) (string, error) {
	if _, err := io.WriteString(p.output, message); err != nil {
		return "", err
	}
	value, err := p.input.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	if len(value) == 0 && errors.Is(err, io.EOF) {
		return "", io.ErrUnexpectedEOF
	}
	return strings.TrimSuffix(strings.TrimSuffix(value, "\n"), "\r"), nil
}

func (p *restorePrompt) secret(message string) (string, error) {
	if _, err := io.WriteString(p.output, message); err != nil {
		return "", err
	}
	value, err := p.readPassword()
	if _, writeErr := io.WriteString(p.output, "\n"); writeErr != nil {
		return "", writeErr
	}
	if err != nil {
		return "", err
	}
	return string(value), nil
}

func applyRestoredFiles(staging string, resolved paths.Paths, restoredDriver string) error {
	return applyRestoredFilesWithCommit(staging, resolved, restoredDriver, nil)
}

func applyRestoredFilesWithCommit(staging string, resolved paths.Paths, restoredDriver string, commit func() error) error {
	type filePlan struct{ staged, target string }
	var plan []filePlan
	names := make([]string, 0)
	if err := filepath.WalkDir(staging, func(filename string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !entry.IsDir() {
			relative, err := filepath.Rel(staging, filename)
			if err != nil {
				return err
			}
			names = append(names, filepath.ToSlash(relative))
		}
		return nil
	}); err != nil {
		return err
	}
	sort.Strings(names)
	for _, name := range names {
		var target string
		switch {
		case name == "server.yml" || name == "secrets.yml" || name == "maintenance.yml":
			target = filepath.Join(resolved.Config, name)
		case strings.HasPrefix(name, "server.d/") || strings.HasPrefix(name, "assets/") || strings.HasPrefix(name, "template/") || strings.HasPrefix(name, "ssl/"):
			target = filepath.Join(resolved.Config, filepath.FromSlash(name))
		case name == "server.db" || name == "users.db":
			if restoredDriver == "" || strings.EqualFold(restoredDriver, "sqlite") {
				target = filepath.Join(resolved.DB, name)
			}
		case strings.HasPrefix(name, "data/"):
			target = filepath.Join(resolved.Data, filepath.FromSlash(strings.TrimPrefix(name, "data/")))
		case name == "app_secrets.json":
			continue
		default:
			return fmt.Errorf("unsupported restored path %s", name)
		}
		if target != "" {
			plan = append(plan, filePlan{staged: filepath.Join(staging, filepath.FromSlash(name)), target: target})
		}
	}
	changes := make([]restoreFileChange, 0, len(plan))
	rollback := func() error {
		var failures []string
		for index := len(changes) - 1; index >= 0; index-- {
			change := changes[index]
			if change.installed {
				if err := os.Remove(change.target); err != nil && !errors.Is(err, os.ErrNotExist) {
					failures = append(failures, err.Error())
				}
			}
			if change.backup != "" {
				if err := os.Rename(change.backup, change.target); err != nil {
					failures = append(failures, err.Error())
				}
			}
			if change.staged != "" {
				_ = os.Remove(change.staged)
			}
		}
		if len(failures) > 0 {
			return fmt.Errorf("restore rollback failed: %s", strings.Join(failures, "; "))
		}
		return nil
	}
	for _, item := range plan {
		parent := filepath.Dir(item.target)
		if err := os.MkdirAll(parent, 0700); err != nil {
			if rollbackErr := rollback(); rollbackErr != nil {
				return rollbackErr
			}
			return err
		}
		newFile, err := os.CreateTemp(parent, ".usenexus-restore-new-")
		if err != nil {
			if rollbackErr := rollback(); rollbackErr != nil {
				return rollbackErr
			}
			return err
		}
		newPath := newFile.Name()
		input, err := os.Open(item.staged)
		if err == nil {
			_, err = io.Copy(newFile, input)
			_ = input.Close()
		}
		if err == nil {
			err = newFile.Sync()
		}
		if err == nil {
			err = os.Chmod(newPath, 0600)
		}
		if closeErr := newFile.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			_ = os.Remove(newPath)
			if rollbackErr := rollback(); rollbackErr != nil {
				return rollbackErr
			}
			return fmt.Errorf("stage restored file: %w", err)
		}
		change := restoreFileChange{target: item.target, staged: newPath}
		if _, err := os.Lstat(item.target); err == nil {
			backupFile, createErr := os.CreateTemp(parent, ".usenexus-restore-old-")
			if createErr != nil {
				_ = os.Remove(newPath)
				if rollbackErr := rollback(); rollbackErr != nil {
					return rollbackErr
				}
				return createErr
			}
			change.backup = backupFile.Name()
			_ = backupFile.Close()
			_ = os.Remove(change.backup)
			if err := os.Rename(item.target, change.backup); err != nil {
				_ = os.Remove(newPath)
				if rollbackErr := rollback(); rollbackErr != nil {
					return rollbackErr
				}
				return fmt.Errorf("preserve current file %s: %w", item.target, err)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			_ = os.Remove(newPath)
			if rollbackErr := rollback(); rollbackErr != nil {
				return rollbackErr
			}
			return fmt.Errorf("inspect current file %s: %w", item.target, err)
		}
		changes = append(changes, change)
		if err := os.Rename(newPath, item.target); err != nil {
			if rollbackErr := rollback(); rollbackErr != nil {
				return rollbackErr
			}
			return fmt.Errorf("install restored file %s: %w", item.target, err)
		}
		changes[len(changes)-1].installed = true
	}
	if commit != nil {
		if err := commit(); err != nil {
			if rollbackErr := rollback(); rollbackErr != nil {
				return rollbackErr
			}
			return err
		}
	}
	for _, change := range changes {
		if change.backup != "" {
			if err := os.Remove(change.backup); err != nil {
				return fmt.Errorf("remove replaced file backup: %w", err)
			}
		}
	}
	return nil
}
