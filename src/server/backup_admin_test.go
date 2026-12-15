package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/backup"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestParseBackupAdminSettings(t *testing.T) {
	form := url.Values{
		"max_backups": {"8"}, "keep_weekly": {"4"}, "keep_monthly": {"6"}, "keep_yearly": {"2"},
		"max_total_size": {"12GiB"}, "max_archive_size": {"6GiB"}, "max_expanded_size": {"24GiB"},
		"max_files": {"12000"}, "max_path_length": {"2048"}, "max_file_size": {"2GiB"}, "max_ratio": {"100"},
	}
	parse := func(values url.Values) *http.Request {
		req := httptest.NewRequest("POST", "/", strings.NewReader(values.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if err := req.ParseForm(); err != nil {
			t.Fatal(err)
		}
		return req
	}
	retention, restore, err := parseBackupAdminSettings(parse(form))
	if err != nil {
		t.Fatal(err)
	}
	if retention.MaxBackups != 8 || retention.KeepWeekly != 4 || retention.KeepMonthly != 6 || retention.KeepYearly != 2 || retention.MaxTotalSize != "12GiB" {
		t.Fatalf("retention settings = %+v", retention)
	}
	if restore.MaxFiles != 12000 || restore.MaxPathLength != 2048 || restore.MaxRatio != 100 || restore.MaxArchiveSize != "6GiB" || restore.MaxExpandedSize != "24GiB" || restore.MaxFileSize != "2GiB" {
		t.Fatalf("restore settings = %+v", restore)
	}
	form.Set("max_ratio", "invalid")
	if _, _, err := parseBackupAdminSettings(parse(form)); err == nil || !strings.Contains(err.Error(), "max_ratio must be a number") {
		t.Fatalf("invalid max_ratio error = %v", err)
	}
}

func TestCreateAdminBackupRejectsUnavailableAndMissingPassword(t *testing.T) {
	app := &App{}
	if _, err := app.createAdminBackup(context.Background(), config.Config{}, ""); err == nil || !strings.Contains(err.Error(), "unavailable") {
		t.Fatalf("unavailable backup service error = %v", err)
	}
	tempDir, err := backup.NewProjectTempDir("webappsgo", "usenexus")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tempDir) })
	database, err := store.Open(context.Background(), "sqlite", "", filepath.Join(tempDir, "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	app = New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	app.SetBackupOptions(filepath.Join(tempDir, "config", "server.yml"), filepath.Join(tempDir, "backups"), filepath.Join(tempDir, "data"))
	cfg := config.Default()
	cfg.Server.Backup.Encryption.Enabled = true
	if _, err := app.createAdminBackup(context.Background(), cfg, ""); err == nil || !strings.Contains(err.Error(), "encryption password is required") {
		t.Fatalf("missing encryption password error = %v", err)
	}
}

func TestAdminBackupsAPIRequiresAdminAndListsBackups(t *testing.T) {
	app, database, _, sessionToken, _, _ := newRateLimitAdminApp(t)
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	tempDir, err := backup.NewProjectTempDir("webappsgo", "usenexus")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tempDir) })
	app.SetBackupOptions(filepath.Join(tempDir, "config", "server.yml"), filepath.Join(tempDir, "backups"), filepath.Join(tempDir, "data"))
	path := "/api/v1/server/administration/backup"
	unauthenticated := httptest.NewRecorder()
	app.Handler().ServeHTTP(unauthenticated, negotiatedTestRequest(http.MethodGet, path, nil))
	if unauthenticated.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated backup list returned %d", unauthenticated.Code)
	}
	settingsRequest := negotiatedTestRequest(http.MethodGet, path+"/settings", nil)
	settingsRequest.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
	settings := httptest.NewRecorder()
	app.Handler().ServeHTTP(settings, settingsRequest)
	if settings.Code != http.StatusOK || !strings.Contains(settings.Body.String(), `"hourly_enabled"`) || !strings.Contains(settings.Body.String(), `"max_backups"`) {
		t.Fatalf("authenticated backup settings returned %d: %s", settings.Code, settings.Body.String())
	}
	request := negotiatedTestRequest(http.MethodGet, path, nil)
	request.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
	listed := httptest.NewRecorder()
	app.Handler().ServeHTTP(listed, request)
	if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), `"count":0`) {
		t.Fatalf("authenticated backup list returned %d: %s", listed.Code, listed.Body.String())
	}
	post := negotiatedTestRequest(http.MethodPost, path, strings.NewReader(`{"backup_file":"missing.tar.gz","password":"secret","confirm":"wrong"}`))
	post.Header.Set("Content-Type", "application/json")
	post.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
	denied := httptest.NewRecorder()
	app.Handler().ServeHTTP(denied, post)
	if denied.Code != http.StatusBadRequest || !strings.Contains(denied.Body.String(), "BAD_REQUEST") {
		t.Fatalf("backup API mutation without a CSRF token did not reach request validation: %d: %s", denied.Code, denied.Body.String())
	}
	restoreRequest := negotiatedTestRequest(http.MethodPost, path+"/restore", strings.NewReader(`{"backup_file":"missing.tar.gz","password":"secret","confirm":"wrong"}`))
	restoreRequest.Header.Set("Content-Type", "application/json")
	restoreRequest.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
	restore := httptest.NewRecorder()
	app.Handler().ServeHTTP(restore, restoreRequest)
	if restore.Code != http.StatusBadRequest || !strings.Contains(restore.Body.String(), "VALIDATION_FAILED") {
		t.Fatalf("restore API returned %d: %s", restore.Code, restore.Body.String())
	}
	missing := negotiatedTestRequest(http.MethodGet, path+"/missing.tar.gz", nil)
	missing.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
	missingResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(missingResponse, missing)
	if missingResponse.Code != http.StatusNotFound {
		t.Fatalf("missing backup details returned %d", missingResponse.Code)
	}
	testRequest := negotiatedTestRequest(http.MethodPost, path+"/test", strings.NewReader(`{"backup_file":"missing.tar.gz"}`))
	testRequest.Header.Set("Content-Type", "application/json")
	testRequest.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
	testResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(testResponse, testRequest)
	if testResponse.Code != http.StatusNotFound {
		t.Fatalf("missing backup verification returned %d: %s", testResponse.Code, testResponse.Body.String())
	}
	download := negotiatedTestRequest(http.MethodGet, path+"/not-a-backup.txt/download", nil)
	download.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
	downloadResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(downloadResponse, download)
	if downloadResponse.Code != http.StatusNotFound {
		t.Fatalf("unsafe backup download returned %d", downloadResponse.Code)
	}
}

func TestAdminRestoreInputUsesSpecifiedJSONNames(t *testing.T) {
	var input adminRestoreInput
	if err := json.Unmarshal([]byte(`{"backup_file":"backup.tar.gz.enc","password":"archive","scheduled_backup_password":"future","confirm":"RESTORE"}`), &input); err != nil {
		t.Fatal(err)
	}
	if input.BackupFile != "backup.tar.gz.enc" || input.Password != "archive" || input.NewScheduledPassword != "future" || input.Confirmation != "RESTORE" {
		t.Fatalf("restore input = %+v", input)
	}
}

func TestAdminBackupPageRendersWithoutJavaScript(t *testing.T) {
	app, database, configPath, sessionToken, csrfToken, _ := newRateLimitAdminApp(t)
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	tempDir, err := backup.NewProjectTempDir("webappsgo", "usenexus")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tempDir) })
	backupDir := filepath.Join(tempDir, "backups")
	if err := os.MkdirAll(backupDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(backupDir, "usenexus_backup_2026-12-02.tar.gz"), []byte("archive"), 0600); err != nil {
		t.Fatal(err)
	}
	app.SetBackupOptions(configPath, backupDir, filepath.Join(tempDir, "data"))
	request := negotiatedTestRequest(http.MethodGet, "/server/administration/backup", nil)
	request.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
	request.AddCookie(&http.Cookie{Name: "usenexus_csrf", Value: csrfToken})
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	body := response.Body.String()
	for _, expected := range []string{"Backup and restore", "Backup schedule and retention", "path length", "Create and verify backup now", "Existing backups", "Current administrator password", "Save backup encryption password", `method="post"`, `/server/administration/backup/settings`, `name="backup.hourly_enabled"`, `/server/administration/backup/usenexus_backup_2026-12-02.tar.gz/delete`} {
		if response.Code != http.StatusOK || !strings.Contains(body, expected) {
			t.Fatalf("backup page missing %q (status %d): %s", expected, response.Code, body)
		}
	}
	if strings.Contains(body, "<script") {
		t.Fatal("backup administration page depends on JavaScript")
	}
}

func TestAdminBackupPasswordPageActionStoresEncryptedPasswordAndReloads(t *testing.T) {
	app, database, configPath, sessionToken, csrfToken, _ := newRateLimitAdminApp(t)
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	app.SetBackupOptions(configPath, filepath.Join(t.TempDir(), "backups"), filepath.Join(t.TempDir(), "data"))
	passwordHash, err := service.HashPassword("CurrentAdminPassword123")
	if err != nil {
		t.Fatal(err)
	}
	admin, err := database.AdminByUsername(context.Background(), "rate-admin")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.ChangeAdminPassword(context.Background(), admin.ID, passwordHash); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateSession(context.Background(), store.Session{TokenHash: service.HashToken(sessionToken), AdminID: admin.ID, CSRFHash: service.HashToken(csrfToken), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	form := url.Values{"csrf_token": {csrfToken}, "current_password": {"CurrentAdminPassword123"}, "password": {"scheduled-backup-password"}, "confirm_password": {"scheduled-backup-password"}}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/backup/password", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: app.adminSessionCookieName(), Value: sessionToken})
	request.AddCookie(&http.Cookie{Name: "usenexus_csrf", Value: csrfToken})
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || strings.Contains(response.Body.String(), "scheduled-backup-password") {
		t.Fatalf("backup password update = %d %s %s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	saved, err := config.Load(configPath)
	if err != nil || saved.Server.Backup.EncryptionPassword != "scheduled-backup-password" {
		secretData, secretErr := os.ReadFile(filepath.Join(filepath.Dir(configPath), "secrets.yml"))
		t.Fatalf("backup password was not loaded after update: %v; redirect=%q; encrypted secret file %q (%v)", err, response.Header().Get("Location"), string(secretData), secretErr)
	}
	secretData, err := os.ReadFile(filepath.Join(filepath.Dir(configPath), "secrets.yml"))
	if err != nil || strings.Contains(string(secretData), "scheduled-backup-password") || !strings.Contains(string(secretData), "enc:v1:") {
		t.Fatalf("backup password was not encrypted at rest: %v", err)
	}
	removeForm := url.Values{"csrf_token": {csrfToken}, "current_password": {"CurrentAdminPassword123"}}
	removeRequest := httptest.NewRequest(http.MethodPost, "/server/administration/backup/password/remove", strings.NewReader(removeForm.Encode()))
	removeRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	removeRequest.AddCookie(&http.Cookie{Name: app.adminSessionCookieName(), Value: sessionToken})
	removeRequest.AddCookie(&http.Cookie{Name: "usenexus_csrf", Value: csrfToken})
	removed := httptest.NewRecorder()
	app.Handler().ServeHTTP(removed, removeRequest)
	if removed.Code != http.StatusSeeOther || !strings.Contains(removed.Header().Get("Location"), "Backup+encryption+disabled") {
		t.Fatalf("backup password removal returned %d: %s", removed.Code, removed.Body.String())
	}
	unencrypted, err := config.Load(configPath)
	if err != nil || unencrypted.Server.Backup.EncryptionPassword != "" || unencrypted.Server.Backup.Encryption.Enabled {
		t.Fatalf("removed backup password remained enabled: %+v, %v", unencrypted.Server.Backup.Encryption, err)
	}
	secretData, err = os.ReadFile(filepath.Join(filepath.Dir(configPath), "secrets.yml"))
	if err != nil || strings.Contains(string(secretData), "encryption_password") {
		t.Fatalf("removed backup password remains in secrets.yml: %v", err)
	}
	if err := config.SaveBackupPassword(configPath, "replacement-backup-password"); err != nil {
		t.Fatal(err)
	}
	if err := config.SaveComplianceStandard(configPath, "gdpr", true); err != nil {
		t.Fatal(err)
	}
	app.UpdateConfig(func(cfg *config.Config) {
		cfg.Server.Backup.EncryptionPassword = "replacement-backup-password"
		cfg.Server.Backup.Encryption.Enabled = true
		cfg.Server.Compliance["gdpr"] = true
	})
	complianceRequest := httptest.NewRequest(http.MethodPost, "/server/administration/backup/password/remove", strings.NewReader(removeForm.Encode()))
	complianceRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	complianceRequest.AddCookie(&http.Cookie{Name: app.adminSessionCookieName(), Value: sessionToken})
	complianceRequest.AddCookie(&http.Cookie{Name: "usenexus_csrf", Value: csrfToken})
	blocked := httptest.NewRecorder()
	app.Handler().ServeHTTP(blocked, complianceRequest)
	if blocked.Code != http.StatusUnprocessableEntity || !strings.Contains(blocked.Body.String(), "cannot be removed") {
		t.Fatalf("compliance mode allowed backup encryption removal: %d %s", blocked.Code, blocked.Body.String())
	}
	retained, err := config.Load(configPath)
	if err != nil || retained.Server.Backup.EncryptionPassword != "replacement-backup-password" {
		t.Fatalf("compliance rejection changed backup password: %q, %v", retained.Server.Backup.EncryptionPassword, err)
	}
}

func TestAdminBackupSettingsPageActionSavesRetentionAndHourlyToggle(t *testing.T) {
	app, database, configPath, sessionToken, csrfToken, _ := newRateLimitAdminApp(t)
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	tempDir, err := backup.NewProjectTempDir("webappsgo", "usenexus")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tempDir) })
	app.SetBackupOptions(configPath, filepath.Join(tempDir, "backups"), filepath.Join(tempDir, "data"))
	taskSettings := config.SchedulerTaskConfig{Schedule: "0 * * * *", Enabled: false}
	app.updateConfig(func(cfg *appConfig) { cfg.Server.Scheduler.Tasks["backup_hourly"] = taskSettings })
	app.schedulerMu.Lock()
	app.schedulerTasks = map[string]scheduledTask{
		"backup_daily":  {name: "Daily backup", typeID: "backup_daily", run: func(context.Context) error { return nil }},
		"backup_hourly": {name: "Hourly backup", typeID: "backup_hourly", run: func(context.Context) error { return nil }},
	}
	app.schedulerMu.Unlock()
	form := url.Values{
		"csrf_token":                      {csrfToken},
		"backup.enabled":                  {"0", "1"},
		"backup.schedule":                 {"15 3 * * *"},
		"backup.hourly_enabled":           {"0", "1"},
		"backup.retention.max_backups":    {"8"},
		"backup.retention.keep_weekly":    {"4"},
		"backup.retention.keep_monthly":   {"6"},
		"backup.retention.keep_yearly":    {"2"},
		"backup.retention.max_total_size": {"12GB"},
		"import.max_archive_size":         {"2G"},
		"import.max_expanded_size":        {"6G"},
		"import.max_files":                {"5000"},
		"import.max_file_size":            {"128M"},
		"import.max_ratio":                {"80"},
	}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/backup/settings", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
	request.AddCookie(&http.Cookie{Name: "usenexus_csrf", Value: csrfToken})
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || !strings.Contains(response.Header().Get("Location"), "status=Backup+settings+saved") {
		t.Fatalf("backup settings POST status=%d Location=%q: %s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	saved, err := config.Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if saved.Server.Backup.Retention.MaxBackups != 8 || saved.Server.Backup.Retention.KeepWeekly != 4 {
		t.Fatalf("backup retention was not saved: %+v", saved.Server.Backup.Retention)
	}
	if saved.Server.Import != (config.ImportConfig{MaxArchiveSize: "2G", MaxExpandedSize: "6G", MaxFiles: 5000, MaxFileSize: "128M", MaxRatio: 80}) {
		t.Fatalf("import settings were not saved: %+v", saved.Server.Import)
	}
	if !app.configSnapshot().Server.Scheduler.Tasks["backup_hourly"].Enabled {
		t.Fatal("hourly backup task was not enabled")
	}
	daily := app.configSnapshot().Server.Scheduler.Tasks["backup_daily"]
	if !daily.Enabled || daily.Schedule != "15 3 * * *" {
		t.Fatalf("daily backup task was not updated: %+v", daily)
	}
}

func TestAdminBackupSettingsAPIUsesNestedPartialSettings(t *testing.T) {
	app, database, configPath, _, _, _ := newRateLimitAdminApp(t)
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	app.ConfigPath = configPath
	app.schedulerMu.Lock()
	app.schedulerTasks = map[string]scheduledTask{
		"backup_daily": {name: "Daily backup", typeID: "backup_daily", run: func(context.Context) error { return nil }},
	}
	app.schedulerMu.Unlock()
	patch := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/backup/settings", strings.NewReader(`{"backup":{"schedule":"30 4 * * *"},"import":{"max_files":5000}}`))
	patch.Header.Set("Content-Type", "application/json")
	patched := httptest.NewRecorder()
	app.adminBackupSettingsAPI(patched, patch)
	if patched.Code != http.StatusOK || !strings.Contains(patched.Body.String(), `"settings"`) || !strings.Contains(patched.Body.String(), `"schedule":"30 4 * * *"`) {
		t.Fatalf("backup settings PATCH = %d %s", patched.Code, patched.Body.String())
	}
	get := httptest.NewRecorder()
	app.adminBackupSettingsAPI(get, httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/backup/settings", nil))
	for _, key := range []string{`"enabled"`, `"hourly_enabled"`, `"retention"`, `"encryption"`, `"import"`, `"max_files":5000`} {
		if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), key) {
			t.Fatalf("backup settings GET omitted %s: status=%d body=%s", key, get.Code, get.Body.String())
		}
	}
	if strings.Contains(get.Body.String(), "encryption_password") {
		t.Fatal("backup settings GET exposed the scheduled backup password")
	}
}

func TestAdminBackupDeletePageActionDeletesOneBackupWithSessionCSRF(t *testing.T) {
	app, database, configPath, sessionToken, csrfToken, _ := newRateLimitAdminApp(t)
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	tempDir, err := backup.NewProjectTempDir("webappsgo", "usenexus")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tempDir) })
	backupDir := filepath.Join(tempDir, "backups")
	if err := os.MkdirAll(backupDir, 0700); err != nil {
		t.Fatal(err)
	}
	const name = "usenexus_backup_2026-12-02.tar.gz"
	path := filepath.Join(backupDir, name)
	if err := os.WriteFile(path, []byte("archive"), 0600); err != nil {
		t.Fatal(err)
	}
	app.SetBackupOptions(configPath, backupDir, filepath.Join(tempDir, "data"))
	form := url.Values{"csrf_token": {csrfToken}}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/backup/"+name+"/delete", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
	request.AddCookie(&http.Cookie{Name: "usenexus_csrf", Value: csrfToken})
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || !strings.Contains(response.Header().Get("Location"), "status=Backup+deleted") {
		t.Fatalf("backup delete POST status=%d Location=%q: %s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("backup still exists after deletion: %v", err)
	}
}

func TestAuthenticatorPagesRenderSecretAndRecoveryCodes(t *testing.T) {
	app, _, _, sessionToken, csrfToken := newPeerAdminTestApp(t)
	request := httptest.NewRequest(http.MethodGet, "/server/administration/peer-admin/profile/security", nil)
	request.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
	request.AddCookie(&http.Cookie{Name: "usenexus_csrf", Value: csrfToken})
	setup := httptest.NewRecorder()
	writeTOTPSetupPage(app, setup, request, csrfToken, "JBSWY3DPEHPK3PXP", "cXJkYXRh", "Enrollment pending")
	for _, expected := range []string{"Set up an authenticator", "JBSWY3DPEHPK3PXP", "Enrollment pending", "Verify authenticator", "admin-navigation", "admin-footer", "Skip to main content"} {
		if setup.Code != http.StatusOK || !strings.Contains(setup.Body.String(), expected) {
			t.Fatalf("authenticator setup page missing %q: %s", expected, setup.Body.String())
		}
	}
	if setup.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("authenticator setup page was cacheable")
	}
	recovery := httptest.NewRecorder()
	writeRecoveryCodes(app, recovery, request, csrfToken, []string{"first-recovery-code", "second-recovery-code"})
	for _, expected := range []string{"Save your recovery keys", "first-recovery-code", "second-recovery-code", "Each key works once", "admin-navigation", "admin-footer", "Skip to main content"} {
		if recovery.Code != http.StatusOK || !strings.Contains(recovery.Body.String(), expected) {
			t.Fatalf("recovery codes page missing %q: %s", expected, recovery.Body.String())
		}
	}
	if recovery.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("recovery codes page was cacheable")
	}
}
