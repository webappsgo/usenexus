package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/backup"
)

func TestAdminBackupRestoreAPIRequiresRuntimeSupervisor(t *testing.T) {
	for _, supervised := range []bool{false, true} {
		t.Run(map[bool]string{false: "without supervisor", true: "with supervisor"}[supervised], func(t *testing.T) {
			app, database, configPath, sessionToken, csrfToken, _ := newRateLimitAdminApp(t)
			t.Cleanup(func() {
				if err := database.Close(); err != nil {
					t.Errorf("close database: %v", err)
				}
			})
			backupDir := filepath.Join(t.TempDir(), "backups")
			if err := os.MkdirAll(backupDir, 0700); err != nil {
				t.Fatal(err)
			}
			app.SetBackupOptions(configPath, backupDir, filepath.Join(t.TempDir(), "data"))
			name := writeAdminRestoreTestArchive(t, backupDir, []backup.InputFile{
				{Path: "server.yml", Data: []byte("server: {}\n")},
				{Path: "app_secrets.json", Data: []byte("{}")},
			})
			var restoreSignal chan RestoreJob
			if supervised {
				restoreSignal = make(chan RestoreJob, 1)
				app.SetRestoreSignal(restoreSignal)
			}
			body := `{"backup_file":"` + name + `","confirm":"RESTORE"}`
			request := negotiatedTestRequest(http.MethodPost, "/api/v1/server/administration/backup/restore", strings.NewReader(body))
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("X-CSRF-Token", csrfToken)
			request.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
			request.AddCookie(&http.Cookie{Name: "usenexus_csrf", Value: csrfToken})
			response := httptest.NewRecorder()
			app.Handler().ServeHTTP(response, request)
			if supervised {
				if response.Code != http.StatusAccepted {
					t.Fatalf("supervised restore returned %d: %s", response.Code, response.Body.String())
				}
				select {
				case job := <-restoreSignal:
					if job == nil {
						t.Fatal("supervised runtime received a nil restore job")
					}
				case <-time.After(time.Second):
					t.Fatal("supervised runtime did not receive the restore job")
				}
				return
			}
			if response.Code != http.StatusServiceUnavailable || !strings.Contains(response.Body.String(), "RESTORE_UNAVAILABLE") {
				t.Fatalf("unsupervised restore returned %d: %s", response.Code, response.Body.String())
			}
			if app.restoreMaintenance.Load() {
				t.Fatal("unsupervised restore entered maintenance")
			}
		})
	}
}

func TestAdminBackupRestorePageRequiresSupervisorAndAcceptsMaintenance(t *testing.T) {
	app, database, configPath, sessionToken, csrfToken, _ := newRateLimitAdminApp(t)
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	backupDir := filepath.Join(t.TempDir(), "backups")
	if err := os.MkdirAll(backupDir, 0700); err != nil {
		t.Fatal(err)
	}
	app.SetBackupOptions(configPath, backupDir, filepath.Join(t.TempDir(), "data"))
	name := writeAdminRestoreTestArchive(t, backupDir, []backup.InputFile{
		{Path: "server.yml", Data: []byte("server: {}\n")},
		{Path: "app_secrets.json", Data: []byte("{}")},
	})
	restoreSignal := make(chan RestoreJob, 1)
	app.SetRestoreSignal(restoreSignal)
	form := url.Values{
		"csrf_token":                {csrfToken},
		"backup_file":               {name},
		"confirm":                   {"RESTORE"},
		"scheduled_backup_password": {""},
	}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/backup/restore", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
	request.AddCookie(&http.Cookie{Name: "usenexus_csrf", Value: csrfToken})
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusAccepted || !strings.Contains(response.Body.String(), "Restore accepted") || !strings.Contains(response.Body.String(), `http-equiv="refresh"`) {
		t.Fatalf("supervised WebUI restore returned %d: %s", response.Code, response.Body.String())
	}
	select {
	case job := <-restoreSignal:
		if job == nil {
			t.Fatal("supervised runtime received a nil WebUI restore job")
		}
	case <-time.After(time.Second):
		t.Fatal("supervised runtime did not receive the WebUI restore job")
	}
}

func writeAdminRestoreTestArchive(t *testing.T, directory string, files []backup.InputFile) string {
	t.Helper()
	created := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	archive, _, err := backup.Create(backup.CreateOptions{
		Version: "1", CreatedAt: created, SnapshotAt: created, AppVersion: "test",
		CreatedBy: "test", Files: files,
	})
	if err != nil {
		t.Fatal(err)
	}
	name, err := backup.FullFilename("usenexus", created, false, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, name), archive, 0600); err != nil {
		t.Fatal(err)
	}
	return name
}
