package backup

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/paths"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestRestoreApplicationDecryptsAndAppliesVerifiedBackup(t *testing.T) {
	root := t.TempDir()
	resolved := paths.Paths{
		Config: filepath.Join(root, "config"),
		Data:   filepath.Join(root, "data"),
		DB:     filepath.Join(root, "data", "db"),
		Backup: filepath.Join(root, "backups"),
	}
	for _, dir := range []string{resolved.Config, resolved.Data, resolved.DB, resolved.Backup} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	key := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	appSecrets, err := json.Marshal([]store.AppSecret{{Name: "installation_secret", Value: "YXBw", Version: 1}})
	if err != nil {
		t.Fatal(err)
	}
	archive, _, err := Create(CreateOptions{
		Version: "1", AppVersion: "older", CreatedAt: time.Now().UTC(), SnapshotAt: time.Now().UTC(),
		Password: "archive password",
		Files: []InputFile{
			{Path: "server.yml", Data: []byte("server:\n  mode: production\ndatabase:\n  driver: sqlite\n")},
			{Path: "secrets.yml", Data: []byte("server:\n  security:\n    encryption_key: " + key + "\n")},
			{Path: "app_secrets.json", Data: appSecrets},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	filename := "usenexus_backup_2026-12-03.tar.gz.enc"
	if err := os.WriteFile(filepath.Join(resolved.Backup, filename), archive, 0600); err != nil {
		t.Fatal(err)
	}
	result, err := RestoreApplication(context.Background(), ApplicationRestoreRequest{
		ProjectOrg: "webappsgo", Paths: resolved, Project: "usenexus", Version: "current", Filename: filename,
		BackupPassword: "archive password", NewScheduledPassword: "future backup password", CurrentConfig: config.Default(),
	})
	if err != nil {
		t.Fatal(err)
	}
	legacyBackup, err := os.ReadFile(filepath.Join(resolved.Config, "server.yml.bak"))
	if err != nil || string(legacyBackup) != "server:\n  mode: production\ndatabase:\n  driver: sqlite\n" {
		t.Fatalf("restored legacy configuration backup = %q, %v", legacyBackup, err)
	}
	if result.Filename != filename || result.BackupVersion != "older" || !result.VersionMismatch {
		t.Fatalf("restore result = %+v", result)
	}
	secretsYAML, err := os.ReadFile(filepath.Join(resolved.Config, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(secretsYAML), "enc:v1:") || strings.Contains(string(secretsYAML), "future backup password") {
		t.Fatalf("scheduled password was not encrypted at rest: %s", secretsYAML)
	}
	database, err := store.Open(context.Background(), "sqlite", "", resolved.DB)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	rows, err := database.AppSecretRows(context.Background())
	if err != nil || len(rows) != 1 || rows[0].Name != "installation_secret" {
		t.Fatalf("restored application secrets = %+v, %v", rows, err)
	}
}

func TestRestoreApplicationRejectsBadInputsBeforeChangingLiveFiles(t *testing.T) {
	root := t.TempDir()
	resolved := paths.Paths{Config: filepath.Join(root, "config"), Data: filepath.Join(root, "data"), DB: filepath.Join(root, "db"), Backup: filepath.Join(root, "backups")}
	for _, dir := range []string{resolved.Config, resolved.Data, resolved.DB, resolved.Backup} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	current := filepath.Join(resolved.Config, "server.yml")
	if err := os.WriteFile(current, []byte("server: {mode: old}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	archive, _, err := Create(CreateOptions{Version: "1", CreatedAt: time.Now().UTC(), SnapshotAt: time.Now().UTC(), Files: []InputFile{{Path: "server.yml", Data: []byte("server: {mode: new}\n")}}})
	if err != nil {
		t.Fatal(err)
	}
	filename := "usenexus_backup_2026-12-03.tar.gz"
	if err := os.WriteFile(filepath.Join(resolved.Backup, filename), archive, 0600); err != nil {
		t.Fatal(err)
	}
	_, err = RestoreApplication(context.Background(), ApplicationRestoreRequest{
		ProjectOrg: "webappsgo", Paths: resolved, Project: "usenexus", Version: "current", Filename: filename, CurrentConfig: config.Default(),
	})
	if err == nil || !strings.Contains(err.Error(), "missing app_secrets.json") {
		t.Fatalf("incomplete archive error = %v", err)
	}
	contents, readErr := os.ReadFile(current)
	if readErr != nil || string(contents) != "server: {mode: old}\n" {
		t.Fatalf("rejected restore changed live config: %q, %v", contents, readErr)
	}
}

func TestPreserveRestoreDatabaseConfigReplacesOrAddsDatabase(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		contains string
	}{
		{name: "replace", input: "server:\n  mode: production\ndatabase:\n  driver: sqlite\n  url: old.db\n", contains: "url: current.db"},
		{name: "add", input: "server:\n  mode: production\n", contains: "url: current.db"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "server.yml")
			if err := os.WriteFile(path, []byte(test.input), 0600); err != nil {
				t.Fatal(err)
			}
			if err := preserveRestoreDatabaseConfig(path, config.DatabaseConfig{Driver: "sqlite", URL: "current.db"}); err != nil {
				t.Fatal(err)
			}
			contents, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(contents), test.contains) || !strings.Contains(string(contents), "driver: sqlite") || strings.Contains(string(contents), "old.db") {
				t.Fatalf("preserved config = %s", contents)
			}
		})
	}
}

func TestPreserveRestoreDatabaseConfigRejectsInvalidRoot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(path, []byte("- not-a-mapping\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := preserveRestoreDatabaseConfig(path, config.DatabaseConfig{Driver: "sqlite"}); err == nil {
		t.Fatal("expected invalid restored configuration root to fail")
	}
}

func TestIsRemoteRestoreConfig(t *testing.T) {
	tests := []struct {
		name string
		cfg  config.Config
		want bool
	}{
		{name: "local sqlite", cfg: config.Config{Database: config.DatabaseConfig{Driver: " sqlite "}}},
		{name: "remote driver", cfg: config.Config{Database: config.DatabaseConfig{Driver: " POSTGRES "}}, want: true},
		{name: "postgres URL", cfg: config.Config{Database: config.DatabaseConfig{URL: " postgres://db"}}, want: true},
		{name: "mysql DSN", cfg: config.Config{Database: config.DatabaseConfig{DSN: " MYSQL://db"}}, want: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := isRemoteRestoreConfig(test.cfg); got != test.want {
				t.Fatalf("isRemoteRestoreConfig() = %t, want %t", got, test.want)
			}
		})
	}
}

func TestPreserveRestoreDatabaseConfigRejectsInvalidYAMLAndMissingFile(t *testing.T) {
	directory := t.TempDir()
	invalidYAML := filepath.Join(directory, "invalid.yml")
	if err := os.WriteFile(invalidYAML, []byte("database: [\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{invalidYAML, filepath.Join(directory, "missing.yml")} {
		if err := preserveRestoreDatabaseConfig(path, config.DatabaseConfig{Driver: "sqlite"}); err == nil {
			t.Errorf("preserveRestoreDatabaseConfig(%q) succeeded; want error", path)
		}
	}
}

func TestApplyRestoredFilesWithCommitInstallsSupportedFiles(t *testing.T) {
	root := t.TempDir()
	staging := filepath.Join(root, "staging")
	resolved := paths.Paths{Config: filepath.Join(root, "config"), Data: filepath.Join(root, "data"), DB: filepath.Join(root, "db")}
	files := map[string]string{
		"server.yml":          "server: restored\n",
		"secrets.yml":         "secrets: restored\n",
		"maintenance.yml":     "maintenance: restored\n",
		"server.d/site.yml":   "site: restored\n",
		"assets/logo.svg":     "<svg />\n",
		"template/email.html": "restored\n",
		"ssl/cert.pem":        "certificate\n",
		"server.db":           "server database\n",
		"users.db":            "users database\n",
		"data/upload.txt":     "upload\n",
		"app_secrets.json":    "application secrets\n",
	}
	for name, contents := range files {
		path := filepath.Join(staging, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := applyRestoredFilesWithCommit(staging, resolved, "sqlite", nil); err != nil {
		t.Fatal(err)
	}
	for name, contents := range files {
		if name == "app_secrets.json" {
			continue
		}
		base := resolved.Config
		if name == "server.db" || name == "users.db" {
			base = resolved.DB
		} else if strings.HasPrefix(name, "data/") {
			base = resolved.Data
			name = strings.TrimPrefix(name, "data/")
		}
		actual, err := os.ReadFile(filepath.Join(base, filepath.FromSlash(name)))
		if err != nil || string(actual) != contents {
			t.Errorf("restored %s = %q, %v", name, actual, err)
		}
	}
}

func TestApplyRestoredFilesWithCommitRollsBackOnCommitFailure(t *testing.T) {
	root := t.TempDir()
	staging := filepath.Join(root, "staging")
	resolved := paths.Paths{Config: filepath.Join(root, "config"), Data: filepath.Join(root, "data")}
	for _, directory := range []string{staging, resolved.Config} {
		if err := os.MkdirAll(directory, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(resolved.Config, "server.yml"), []byte("server: current\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for name, contents := range map[string]string{"server.yml": "server: restored\n", "data/upload.txt": "upload\n"} {
		path := filepath.Join(staging, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	commitErr := errors.New("database commit failed")
	err := applyRestoredFilesWithCommit(staging, resolved, "sqlite", func() error { return commitErr })
	if !errors.Is(err, commitErr) {
		t.Fatalf("restore error = %v, want %v", err, commitErr)
	}
	current, err := os.ReadFile(filepath.Join(resolved.Config, "server.yml"))
	if err != nil || string(current) != "server: current\n" {
		t.Fatalf("server config after rollback = %q, %v", current, err)
	}
	if _, err := os.Stat(filepath.Join(resolved.Data, "upload.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("newly restored upload survived rollback: %v", err)
	}
}

func TestApplyRestoredFilesReplacesIncludedTrees(t *testing.T) {
	root := t.TempDir()
	staging := filepath.Join(root, "staging")
	resolved := paths.Paths{Config: filepath.Join(root, "config"), Data: filepath.Join(root, "data"), DB: filepath.Join(root, "data", "db")}
	for _, path := range []string{
		filepath.Join(staging, "server.d"), filepath.Join(staging, "data", "uploads"),
		filepath.Join(resolved.Config, "server.d"), filepath.Join(resolved.Data, "uploads"),
	} {
		if err := os.MkdirAll(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	for path, contents := range map[string]string{
		filepath.Join(staging, "server.d", "site.yml"):             "site: restored\n",
		filepath.Join(staging, "data", "uploads", "new.txt"):       "new upload\n",
		filepath.Join(staging, "server.db"):                        "restored database",
		filepath.Join(resolved.Config, "server.d", "obsolete.yml"): "obsolete: true\n",
		filepath.Join(resolved.Data, "uploads", "old.txt"):         "old upload\n",
	} {
		if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := applyRestoredFilesWithCommit(staging, resolved, "sqlite", nil); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		filepath.Join(resolved.Config, "server.d", "obsolete.yml"),
		filepath.Join(resolved.Data, "uploads", "old.txt"),
	} {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("stale restored-tree path %s remains: %v", path, err)
		}
	}
	for _, path := range []string{
		filepath.Join(resolved.Config, "server.d", "site.yml"),
		filepath.Join(resolved.Data, "uploads", "new.txt"),
	} {
		if _, err := os.Stat(path); err != nil {
			t.Errorf("restored-tree path %s missing: %v", path, err)
		}
	}
	if contents, err := os.ReadFile(filepath.Join(resolved.DB, "server.db")); err != nil || string(contents) != "restored database" {
		t.Fatalf("restored database inside replaced data tree = %q, %v", contents, err)
	}
}

func TestApplyRestoredTreesRollBackOnCommitFailure(t *testing.T) {
	root := t.TempDir()
	staging := filepath.Join(root, "staging")
	resolved := paths.Paths{Config: filepath.Join(root, "config")}
	stagedFile := filepath.Join(staging, "assets", "logo.svg")
	liveFile := filepath.Join(resolved.Config, "assets", "old.svg")
	for _, path := range []string{filepath.Dir(stagedFile), filepath.Dir(liveFile)} {
		if err := os.MkdirAll(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(stagedFile, []byte("new"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(liveFile, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	commitErr := errors.New("database commit failed")
	if err := applyRestoredFilesWithCommit(staging, resolved, "sqlite", func() error { return commitErr }); !errors.Is(err, commitErr) {
		t.Fatalf("restore error = %v, want %v", err, commitErr)
	}
	if contents, err := os.ReadFile(liveFile); err != nil || string(contents) != "old" {
		t.Fatalf("original tree after rollback = %q, %v", contents, err)
	}
	if _, err := os.Stat(filepath.Join(resolved.Config, "assets", "logo.svg")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("staged tree survived rollback: %v", err)
	}
}
