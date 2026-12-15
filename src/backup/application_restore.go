package backup

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/paths"
	"github.com/webappsgo/usenexus/src/server/store"
)

type ApplicationRestoreRequest struct {
	ProjectOrg           string
	Paths                paths.Paths
	Project              string
	Version              string
	Filename             string
	BackupPassword       string
	NewScheduledPassword string
	CurrentOperatorToken string
	CurrentConfig        config.Config
}

type ApplicationRestoreResult struct {
	Filename         string
	BackupVersion    string
	VersionMismatch  bool
	NewOperatorToken string
}

// RestoreApplication verifies, stages, validates, and atomically applies a backup.
func RestoreApplication(ctx context.Context, request ApplicationRestoreRequest) (result ApplicationRestoreResult, resultErr error) {
	if request.ProjectOrg == "" || request.Project == "" || request.Paths.Config == "" || request.Paths.Data == "" || request.Paths.DB == "" || request.Paths.Backup == "" || request.Filename == "" {
		return ApplicationRestoreResult{}, errors.New("project organization, project name, archive filename, and restore directories are required")
	}
	archivePath, err := BackupFilePath(request.Paths.Backup, request.Project, request.Filename)
	if err != nil {
		return ApplicationRestoreResult{}, fmt.Errorf("invalid backup filename: %w", err)
	}
	limits, err := LimitsFromConfig(request.CurrentConfig.Server.Restore)
	if err != nil {
		return ApplicationRestoreResult{}, err
	}
	backupPassword := request.BackupPassword
	request.BackupPassword = ""
	contents, err := ReadIncrementalPair(request.Paths.Backup, request.Filename, backupPassword, limits)
	if err != nil {
		return ApplicationRestoreResult{}, fmt.Errorf("verify backup before restore: %w", err)
	}
	defer clearRestoreContents(contents.Files)
	if _, err := os.Stat(archivePath); err != nil {
		return ApplicationRestoreResult{}, fmt.Errorf("open backup: %w", err)
	}
	tempDir, err := NewProjectTempDir(request.ProjectOrg, request.Project+"-restore")
	if err != nil {
		return ApplicationRestoreResult{}, err
	}
	defer func() {
		if err := os.RemoveAll(tempDir); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("remove restore staging directory: %w", err))
		}
	}()
	staging := filepath.Join(tempDir, "contents")
	if err := ExtractWithLimits(contents, staging, limits); err != nil {
		return ApplicationRestoreResult{}, fmt.Errorf("stage verified backup: %w", err)
	}
	if err := VerifyDatabases(contents, filepath.Join(tempDir, "database-check")); err != nil {
		return ApplicationRestoreResult{}, fmt.Errorf("verify backup databases: %w", err)
	}
	if _, ok := contents.Files["server.yml"]; !ok {
		return ApplicationRestoreResult{}, errors.New("backup is missing server.yml; no files were changed")
	}
	appSecrets, ok := contents.Files["app_secrets.json"]
	if !ok {
		return ApplicationRestoreResult{}, errors.New("backup is missing app_secrets.json; no files were changed")
	}
	stagedServerPath := filepath.Join(staging, "server.yml")
	var stagedConfig config.Config
	if err := yaml.Unmarshal(contents.Files["server.yml"], &stagedConfig); err != nil {
		return ApplicationRestoreResult{}, fmt.Errorf("validate backup server.yml: %w", err)
	}
	stagedConfig, err = config.Load(stagedServerPath)
	if err != nil {
		return ApplicationRestoreResult{}, fmt.Errorf("load staged backup configuration: %w", err)
	}
	archiveDriver := stagedConfig.Database.Driver
	if isRemoteRestoreConfig(request.CurrentConfig) {
		if err := preserveRestoreDatabaseConfig(stagedServerPath, request.CurrentConfig.Database); err != nil {
			return ApplicationRestoreResult{}, fmt.Errorf("preserve configured remote database: %w", err)
		}
		stagedConfig.Database = request.CurrentConfig.Database
	}
	newOperatorToken := ""
	if request.CurrentOperatorToken != "" {
		if err := config.SaveServerOperatorToken(stagedServerPath, request.CurrentOperatorToken); err != nil {
			return ApplicationRestoreResult{}, fmt.Errorf("preserve current server operator token: %w", err)
		}
		stagedConfig.Server.OperatorToken = request.CurrentOperatorToken
	} else if stagedConfig.Server.OperatorTokenGenerated {
		newOperatorToken = stagedConfig.Server.OperatorToken
	}
	newScheduledPassword := request.NewScheduledPassword
	request.NewScheduledPassword = ""
	if contents.Manifest.Encrypted {
		if newScheduledPassword == "" {
			return ApplicationRestoreResult{}, errors.New("a new scheduled backup password is required for encrypted backup restore")
		}
		if err := config.SaveBackupPassword(stagedServerPath, newScheduledPassword); err != nil {
			return ApplicationRestoreResult{}, fmt.Errorf("prepare new scheduled backup password: %w", err)
		}
	}
	if err := applyRestoredFilesWithCommit(staging, request.Paths, stagedConfig.Database.Driver, func() (resultErr error) {
		dbCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		database, err := store.OpenConfigured(dbCtx, stagedConfig, request.Paths.Config, request.Paths.DB)
		if err != nil {
			return fmt.Errorf("open restored application database: %w", err)
		}
		defer func() {
			if closeErr := database.Close(); closeErr != nil {
				resultErr = errors.Join(resultErr, fmt.Errorf("close restored application database: %w", closeErr))
			}
		}()
		if !isRemoteRestoreConfig(stagedConfig) {
			if err := database.ImportAppSecrets(dbCtx, appSecrets); err != nil {
				return fmt.Errorf("restore application secrets: %w", err)
			}
			return nil
		}
		seedServer, seedUsers := "", ""
		if strings.EqualFold(archiveDriver, "sqlite") || archiveDriver == "" {
			if _, serverExists := contents.Files["server.db"]; !serverExists {
				return errors.New("SQLite backup is missing server.db required to seed the remote database")
			}
			if _, usersExists := contents.Files["users.db"]; !usersExists {
				return errors.New("SQLite backup is missing users.db required to seed the remote database")
			}
			seedServer = filepath.Join(staging, "server.db")
			seedUsers = filepath.Join(staging, "users.db")
		}
		if _, _, err := database.RestoreRemoteState(dbCtx, seedServer, seedUsers, appSecrets); err != nil {
			return fmt.Errorf("restore remote database state: %w", err)
		}
		return nil
	}); err != nil {
		return ApplicationRestoreResult{}, fmt.Errorf("apply restored files: %w", err)
	}
	return ApplicationRestoreResult{
		Filename: request.Filename, BackupVersion: contents.Manifest.AppVersion,
		VersionMismatch:  contents.Manifest.AppVersion != "" && contents.Manifest.AppVersion != request.Version,
		NewOperatorToken: newOperatorToken,
	}, nil
}

func isRemoteRestoreConfig(cfg config.Config) bool {
	driver := strings.ToLower(strings.TrimSpace(cfg.Database.Driver))
	switch driver {
	case "pgx", "postgres", "postgresql", "pgsql", "mysql", "mariadb", "sqlserver", "mssql", "libsql", "turso":
		return true
	}
	for _, value := range []string{cfg.Database.URL, cfg.Database.DSN} {
		lower := strings.ToLower(strings.TrimSpace(value))
		if strings.HasPrefix(lower, "postgres://") || strings.HasPrefix(lower, "postgresql://") || strings.HasPrefix(lower, "mysql://") || strings.HasPrefix(lower, "mariadb://") || strings.HasPrefix(lower, "mssql://") || strings.HasPrefix(lower, "sqlserver://") || strings.HasPrefix(lower, "libsql://") || strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "http://") {
			return true
		}
	}
	return false
}

func preserveRestoreDatabaseConfig(configPath string, database config.DatabaseConfig) error {
	contents, err := os.ReadFile(configPath)
	if err != nil {
		return err
	}
	var document yaml.Node
	if err := yaml.Unmarshal(contents, &document); err != nil {
		return err
	}
	if len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		return errors.New("restored configuration root must be a mapping")
	}
	databaseYAML, err := yaml.Marshal(database)
	if err != nil {
		return err
	}
	var replacement yaml.Node
	if err := yaml.Unmarshal(databaseYAML, &replacement); err != nil || len(replacement.Content) == 0 {
		return errors.New("encode current database configuration")
	}
	root := document.Content[0]
	found := false
	for index := 0; index+1 < len(root.Content); index += 2 {
		if root.Content[index].Value == "database" {
			root.Content[index+1] = replacement.Content[0]
			found = true
			break
		}
	}
	if !found {
		root.Content = append(root.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "database"},
			replacement.Content[0],
		)
	}
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return err
	}
	return os.WriteFile(configPath, encoded, 0600)
}

func clearRestoreContents(contents map[string][]byte) {
	for _, data := range contents {
		clear(data)
	}
}

type restoreFileChange struct {
	target    string
	backup    string
	staged    string
	installed bool
}

type restoreTreeChange struct {
	target    string
	backup    string
	staged    string
	installed bool
}

// applyRestoredFilesWithCommit replaces restored files and rolls them back if
// the database-side application-secret commit fails.
func applyRestoredFilesWithCommit(staging string, resolved paths.Paths, restoredDriver string, commit func() error) error {
	type filePlan struct{ staged, target string }
	var plan []filePlan
	trees := make(map[string]string)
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
		case strings.HasPrefix(name, "server.d/"):
			treeTarget := filepath.Join(resolved.Config, "server.d")
			trees[treeTarget] = filepath.Join(staging, "server.d")
			target = filepath.Join(resolved.Config, filepath.FromSlash(name))
		case strings.HasPrefix(name, "assets/"):
			treeTarget := filepath.Join(resolved.Config, "assets")
			trees[treeTarget] = filepath.Join(staging, "assets")
			target = filepath.Join(resolved.Config, filepath.FromSlash(name))
		case strings.HasPrefix(name, "template/"):
			treeTarget := filepath.Join(resolved.Config, "template")
			trees[treeTarget] = filepath.Join(staging, "template")
			target = filepath.Join(resolved.Config, filepath.FromSlash(name))
		case strings.HasPrefix(name, "ssl/"):
			target = filepath.Join(resolved.Config, filepath.FromSlash(name))
		case strings.HasPrefix(name, "data/"):
			trees[resolved.Data] = filepath.Join(staging, "data")
			target = filepath.Join(resolved.Data, filepath.FromSlash(strings.TrimPrefix(name, "data/")))
		case name == "server.yml" || name == "server.yml.bak" || name == "secrets.yml" || name == "maintenance.yml":
			target = filepath.Join(resolved.Config, name)
		case name == "server.db" || name == "users.db":
			if restoredDriver == "" || strings.EqualFold(restoredDriver, "sqlite") {
				target = filepath.Join(resolved.DB, name)
			}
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
	treeChanges := make([]restoreTreeChange, 0, len(trees))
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
		for index := len(treeChanges) - 1; index >= 0; index-- {
			change := treeChanges[index]
			if change.installed {
				if err := os.RemoveAll(change.target); err != nil {
					failures = append(failures, err.Error())
				}
			}
			if change.backup != "" {
				if err := os.Rename(change.backup, change.target); err != nil {
					failures = append(failures, err.Error())
				}
			}
			if change.staged != "" {
				if err := os.RemoveAll(change.staged); err != nil {
					failures = append(failures, err.Error())
				}
			}
		}
		if len(failures) > 0 {
			return fmt.Errorf("restore rollback failed: %s", strings.Join(failures, "; "))
		}
		return nil
	}
	treeTargets := make([]string, 0, len(trees))
	for target := range trees {
		treeTargets = append(treeTargets, target)
	}
	sort.Strings(treeTargets)
	for _, target := range treeTargets {
		staged, err := stageRestoreTree(trees[target], filepath.Dir(target))
		if err != nil {
			if rollbackErr := rollback(); rollbackErr != nil {
				return rollbackErr
			}
			return fmt.Errorf("stage restored directory %s: %w", filepath.Base(target), err)
		}
		change := restoreTreeChange{target: target, staged: staged}
		if _, err := os.Lstat(target); err == nil {
			backup, err := vacantRestorePath(filepath.Dir(target), ".usenexus-restore-old-tree-")
			if err != nil {
				_ = os.RemoveAll(staged)
				if rollbackErr := rollback(); rollbackErr != nil {
					return rollbackErr
				}
				return err
			}
			if err := os.Rename(target, backup); err != nil {
				_ = os.RemoveAll(staged)
				if rollbackErr := rollback(); rollbackErr != nil {
					return rollbackErr
				}
				return fmt.Errorf("preserve current directory %s: %w", filepath.Base(target), err)
			}
			change.backup = backup
		} else if !errors.Is(err, os.ErrNotExist) {
			_ = os.RemoveAll(staged)
			if rollbackErr := rollback(); rollbackErr != nil {
				return rollbackErr
			}
			return fmt.Errorf("inspect current directory %s: %w", filepath.Base(target), err)
		}
		treeChanges = append(treeChanges, change)
		if err := os.Rename(staged, target); err != nil {
			if rollbackErr := rollback(); rollbackErr != nil {
				return rollbackErr
			}
			return fmt.Errorf("install restored directory %s: %w", filepath.Base(target), err)
		}
		treeChanges[len(treeChanges)-1].installed = true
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
	for _, change := range treeChanges {
		if change.backup != "" {
			if err := os.RemoveAll(change.backup); err != nil {
				return fmt.Errorf("remove replaced directory backup: %w", err)
			}
		}
	}
	return nil
}

func stageRestoreTree(source, parent string) (string, error) {
	if err := os.MkdirAll(parent, 0700); err != nil {
		return "", err
	}
	root, err := os.MkdirTemp(parent, ".usenexus-restore-new-tree-")
	if err != nil {
		return "", err
	}
	err = filepath.WalkDir(source, func(filename string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		relative, err := filepath.Rel(source, filename)
		if err != nil {
			return err
		}
		if relative == "." {
			return nil
		}
		target := filepath.Join(root, relative)
		if entry.IsDir() {
			return os.MkdirAll(target, 0700)
		}
		if entry.Type()&os.ModeSymlink != 0 || !entry.Type().IsRegular() {
			return fmt.Errorf("restored directory contains a non-regular file: %s", relative)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
			return err
		}
		input, err := os.Open(filename)
		if err != nil {
			return err
		}
		output, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			_ = input.Close()
			return err
		}
		_, copyErr := io.Copy(output, input)
		inputErr := input.Close()
		syncErr := output.Sync()
		closeErr := output.Close()
		for _, copyFailure := range []error{copyErr, inputErr, syncErr, closeErr} {
			if copyFailure != nil {
				return copyFailure
			}
		}
		return nil
	})
	if err != nil {
		_ = os.RemoveAll(root)
		return "", err
	}
	return root, nil
}

func vacantRestorePath(parent, prefix string) (string, error) {
	file, err := os.CreateTemp(parent, prefix)
	if err != nil {
		return "", err
	}
	path := file.Name()
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return "", err
	}
	if err := os.Remove(path); err != nil {
		return "", err
	}
	return path, nil
}
