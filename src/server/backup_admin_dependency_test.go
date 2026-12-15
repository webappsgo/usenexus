package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/backup"
	"github.com/webappsgo/usenexus/src/config"
)

func TestAdminBackupDeleteRejectsRetainedIncrementalBase(t *testing.T) {
	app, database, _, sessionToken, csrfToken, _ := newRateLimitAdminApp(t)
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	root := t.TempDir()
	configPath, err := config.EnsureFile(filepath.Join(root, "config"))
	if err != nil {
		t.Fatal(err)
	}
	backupDir := filepath.Join(root, "backups")
	if err := os.MkdirAll(backupDir, 0700); err != nil {
		t.Fatal(err)
	}
	app.SetBackupOptions(configPath, backupDir, filepath.Join(root, "data"))
	now := time.Now().UTC()
	baseName, err := backup.FullFilename("usenexus", now, false, false)
	if err != nil {
		t.Fatal(err)
	}
	base, manifest, err := backup.Create(backup.CreateOptions{Version: "1", CreatedAt: now, CreatedBy: "test", AppVersion: "1", SnapshotAt: now, Files: []backup.InputFile{{Path: "data.txt", Data: []byte("base")}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(backupDir, baseName), base, 0600); err != nil {
		t.Fatal(err)
	}
	incrementalName := "usenexus-hourly.tar.gz"
	incremental, _, err := backup.Create(backup.CreateOptions{Version: "1", CreatedAt: now, CreatedBy: "test", AppVersion: "1", SnapshotAt: now.Add(time.Minute), BaseBackup: baseName, BaseSHA256: manifest.SHA256, Files: []backup.InputFile{{Path: "data.txt", Data: []byte("incremental")}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(backupDir, incrementalName), incremental, 0600); err != nil {
		t.Fatal(err)
	}
	request := negotiatedTestRequest(http.MethodDelete, "/api/v1/server/administration/backup/"+baseName, nil)
	request.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
	request.AddCookie(&http.Cookie{Name: "usenexus_csrf", Value: csrfToken})
	request.Header.Set("X-CSRF-Token", csrfToken)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), "BACKUP_BASE_IN_USE") || !strings.Contains(response.Body.String(), incrementalName) {
		t.Fatalf("base deletion returned %d: %s", response.Code, response.Body.String())
	}
	if _, err := os.Stat(filepath.Join(backupDir, baseName)); err != nil {
		t.Fatalf("protected base archive was removed: %v", err)
	}
}
