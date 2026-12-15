package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/webappsgo/usenexus/src/backup"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/paths"
	"github.com/webappsgo/usenexus/src/server/store"
)

func runMaintenanceBackup(name string, resolved paths.Paths, arguments []string) (resultErr error) {
	if len(arguments) > 0 && arguments[0] == "test" {
		return runMaintenanceBackupTest(name, resolved, arguments[1:], os.Stdout)
	}
	includeSSL, includeData := false, false
	password := ""
	outputPath := ""
	for index := 0; index < len(arguments); index++ {
		argument := arguments[index]
		switch {
		case argument == "--include-ssl":
			includeSSL = true
		case argument == "--include-data":
			includeData = true
		case argument == "--password":
			if index+1 >= len(arguments) || strings.HasPrefix(arguments[index+1], "--") {
				return errors.New("--password requires a value")
			}
			index++
			password = arguments[index]
		case strings.HasPrefix(argument, "--password="):
			password = strings.TrimPrefix(argument, "--password=")
		case strings.HasPrefix(argument, "-"):
			return fmt.Errorf("unsupported backup option %q", argument)
		default:
			if outputPath != "" {
				return errors.New("usage: --maintenance backup [filename] [--include-ssl] [--include-data] [--password value]")
			}
			outputPath = argument
		}
	}
	configFile, err := config.EnsureFile(resolved.Config)
	if err != nil {
		return err
	}
	cfg, err := config.Load(configFile)
	if err != nil {
		return err
	}
	if cfg.Server.Backup.PasswordUnreadable || cfg.Server.Security.EncryptionKeyUnreadable {
		return errors.New("backup encryption settings cannot be read; repair secrets.yml")
	}
	if password == "" {
		password = cfg.Server.Backup.EncryptionPassword
	}
	if cfg.Server.Compliance.AnyEnabled() && password == "" {
		return errors.New("compliance mode requires an encrypted backup; set server.backup.encryption_password in secrets.yml")
	}
	dsn := cfg.Database.URL
	if dsn == "" {
		dsn = cfg.Database.DSN
	}
	if strings.EqualFold(cfg.Database.Driver, "libsql") || strings.EqualFold(cfg.Database.Driver, "turso") || strings.HasPrefix(strings.ToLower(dsn), "libsql://") || strings.HasPrefix(strings.ToLower(dsn), "https://") {
		if dsn == "" {
			return errors.New("libSQL requires a remote database URL")
		}
		if cfg.Database.Token != "" && !strings.Contains(dsn, "authToken=") {
			separator := "?"
			if strings.Contains(dsn, "?") {
				separator = "&"
			}
			dsn += separator + "authToken=" + url.QueryEscape(cfg.Database.Token)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	database, err := store.Open(ctx, cfg.Database.Driver, dsn, resolved.DB)
	if err != nil {
		return fmt.Errorf("open application database for backup: %w", err)
	}
	defer func() {
		if closeErr := database.Close(); closeErr != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close application database after backup: %w", closeErr))
		}
	}()
	temporaryDir, err := backup.NewProjectTempDir("webappsgo", "usenexus")
	if err != nil {
		return err
	}
	defer func() {
		if err := os.RemoveAll(temporaryDir); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("remove backup temporary directory: %w", err))
		}
	}()
	result, err := backup.CreateApplicationBackup(ctx, backup.ApplicationRequest{
		ConfigDir: resolved.Config, DataDir: resolved.Data, BackupDir: resolved.Backup,
		OutputPath: outputPath,
		Project:    "usenexus", Version: Version, CreatedBy: "cli", TempDir: temporaryDir,
		Password: password, IncludeSSL: includeSSL, IncludeData: includeData, Config: cfg, Store: database,
	})
	if err != nil {
		return err
	}
	info, err := os.Stat(result.Path)
	if err != nil {
		return fmt.Errorf("inspect verified backup: %w", err)
	}
	if _, err := fmt.Fprintf(os.Stdout, "Verified backup created: %s (%d bytes)\n", filepath.Base(result.Path), info.Size()); err != nil {
		return fmt.Errorf("write backup result: %w", err)
	}
	return nil
}

func runMaintenanceBackupTest(name string, resolved paths.Paths, arguments []string, output io.Writer) error {
	if len(arguments) > 1 {
		return errors.New("usage: --maintenance backup test [file]")
	}
	configFile, err := config.EnsureFile(resolved.Config)
	if err != nil {
		return err
	}
	cfg, err := config.Load(configFile)
	if err != nil {
		return err
	}
	limits, err := backup.LimitsFromConfig(cfg.Server.Restore)
	if err != nil {
		return err
	}
	filename := ""
	if len(arguments) == 1 {
		filename = arguments[0]
	}
	names := []string{filename}
	if filename == "" {
		full, err := backup.SelectNewestFull(resolved.Backup, name)
		if err != nil {
			return fmt.Errorf("select newest full backup: %w", err)
		}
		names = []string{full}
		files, err := backup.ListBackupFiles(resolved.Backup, name)
		if err != nil {
			return err
		}
		for _, file := range files {
			if file.Type == "incremental" {
				names = append(names, file.Name)
			}
		}
	}
	password := os.Getenv(strings.ToUpper(name) + "_BACKUP_PASSWORD")
	for _, file := range names {
		archivePath, err := backup.BackupFilePath(resolved.Backup, name, file)
		if err != nil {
			return fmt.Errorf("backup %s: %w", file, err)
		}
		info, err := os.Stat(archivePath)
		if err != nil {
			return fmt.Errorf("inspect backup %s: %w", file, err)
		}
		if limits.MaxArchiveBytes > 0 && info.Size() > limits.MaxArchiveBytes {
			return fmt.Errorf("%w: backup %s exceeds max_archive_size", backup.ErrRestoreLimit, file)
		}
		if strings.HasSuffix(file, ".enc") && password == "" {
			if !term.IsTerminal(int(os.Stdin.Fd())) {
				return errors.New("encrypted backup requires USENEXUS_BACKUP_PASSWORD or an interactive password prompt")
			}
			if _, err := fmt.Fprint(output, "Enter backup password: "); err != nil {
				return fmt.Errorf("write backup password prompt: %w", err)
			}
			secret, err := term.ReadPassword(int(os.Stdin.Fd()))
			if _, writeErr := fmt.Fprintln(output); writeErr != nil {
				return fmt.Errorf("write password prompt newline: %w", writeErr)
			}
			if err != nil {
				return fmt.Errorf("read backup password: %w", err)
			}
			password = string(secret)
		}
		contents, err := backup.ReadIncrementalPair(resolved.Backup, file, password, limits)
		if err != nil {
			return fmt.Errorf("verify backup %s: %w", file, err)
		}
		temporaryDir, err := backup.NewProjectTempDir("webappsgo", name)
		if err != nil {
			return err
		}
		staging := filepath.Join(temporaryDir, "contents")
		if err := backup.ExtractWithLimits(contents, staging, limits); err != nil {
			_ = os.RemoveAll(temporaryDir)
			return fmt.Errorf("extract backup %s for verification: %w", file, err)
		}
		verifyErr := backup.VerifyDatabases(contents, filepath.Join(temporaryDir, "database-check"))
		removeErr := os.RemoveAll(temporaryDir)
		if verifyErr != nil {
			return fmt.Errorf("verify databases in backup %s: %w", file, verifyErr)
		}
		if removeErr != nil {
			return fmt.Errorf("remove temporary backup verification data: %w", removeErr)
		}
		if _, err := fmt.Fprintf(output, "%s: OK (%d files)\n", file, len(contents.Files)); err != nil {
			return fmt.Errorf("write backup verification result: %w", err)
		}
	}
	return nil
}
