package server

import (
	"context"
	"errors"
	"fmt"
	"html/template"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/backup"
	"github.com/webappsgo/usenexus/src/common/i18n"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
)

var (
	errBackupNotFound  = errors.New("backup was not found")
	errBackupBaseInUse = errors.New("backup is the base of a retained incremental")
)

type backupAdminPageData struct {
	AdminPath          string
	APIVersion         string
	Username           string
	CSRF               string
	GuestCSRF          string
	Theme              string
	Lang               string
	Dir                string
	NextTheme          string
	ThemeIcon          string
	Files              []backup.BackupFileInfo
	Retention          config.BackupRetentionConfig
	Import             config.ImportConfig
	Restore            config.RestoreConfig
	DailyEnabled       bool
	DailySchedule      string
	HourlyEnabled      bool
	PasswordConfigured bool
	ComplianceEnabled  bool
	Warning            string
	Status             string
	Error              string
}

func (a *App) adminBackupPage(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	data := backupAdminPageData{AdminPath: a.configSnapshot().Server.AdminPath, APIVersion: a.configSnapshot().Server.APIVersion, Username: admin.Username, Theme: a.adminPreferenceTheme(r), Lang: requestLanguage(r), Dir: i18n.Direction(requestLanguage(r)), NextTheme: nextPreferenceTheme(a.adminPreferenceTheme(r)), ThemeIcon: themeIcon(a.adminPreferenceTheme(r)), GuestCSRF: ensurePreferenceCSRF(w, r, a)}
	data.CSRF = a.adminCSRFCookie(w, r, session)
	cfg, err := config.Load(a.ConfigPath)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	data.Retention = cfg.Server.Backup.Retention
	data.Import = cfg.Server.Import
	data.Restore = cfg.Server.Restore
	daily := cfg.Scheduler.Tasks["backup_daily"]
	data.DailyEnabled = daily.Enabled
	data.DailySchedule = daily.Schedule
	data.PasswordConfigured = cfg.Server.Backup.Encryption.Enabled
	data.ComplianceEnabled = cfg.Server.Compliance.AnyEnabled()
	data.Warning = r.URL.Query().Get("warning")
	data.Status = r.URL.Query().Get("status")
	data.Error = r.URL.Query().Get("error")
	if settings, exists := cfg.Scheduler.Tasks["backup_hourly"]; exists {
		data.HourlyEnabled = settings.Enabled
	}
	if r.Method == http.MethodPost {
		if parseLimitedForm(w, r, 16384, "password") != nil || !a.validSessionCSRF(r, session) {
			http.Error(w, "The form expired or could not be read.", http.StatusForbidden)
			return
		}
		if action := r.FormValue("action"); action != "" && action != "create" {
			http.Error(w, "choose a valid backup action", http.StatusBadRequest)
			return
		}
		password := r.FormValue("password")
		result, actionErr := a.createAdminBackup(r.Context(), cfg, password)
		if actionErr == nil {
			a.recordAudit(r, audit.Entry{Event: "backup.created", Category: "backup", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"type": "backup", "id": result.Filename}, Details: map[string]any{"filename": result.Filename, "encrypted": result.Manifest.Encrypted, "verified": true, "created_by": admin.Username}, Result: "success"})
			a.notifyAdmins(r.Context(), "backup_complete", "success", "Backup completed", "A verified backup was created successfully.", "/server/"+a.configSnapshot().Server.AdminPath+"/backup", true)
		}
		if actionErr != nil {
			a.recordAudit(r, audit.Entry{Event: "backup.failed", Category: "backup", Severity: "error", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Details: map[string]any{"error": actionErr.Error()}, Result: "failure"})
			a.notifyAdmins(r.Context(), "backup_failed", "error", "Backup failed", "The requested backup could not be created. Review the backup page for details.", "/server/"+a.configSnapshot().Server.AdminPath+"/backup", true)
			http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/backup?error="+url.QueryEscape(actionErr.Error()), http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/backup?status=Backup+created+and+verified", http.StatusSeeOther)
		return
	}
	data.Files, err = backup.ListBackupFiles(a.BackupDir, "usenexus")
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		a.internalError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := backupAdminPageTemplate.Execute(w, data); err != nil {
		a.Logger.Error("render backup page", "request_id", RequestIDFromContext(r.Context()), "error", err)
	}
}

func (a *App) adminBackupSettingsPageAction(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if parseLimitedForm(w, r, 8192, "password", "current_password", "confirm_password") != nil || !a.validSessionCSRF(r, session) {
		http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/backup?error=The+form+expired+or+could+not+be+read", http.StatusSeeOther)
		return
	}
	retention, dailyEnabled, dailySchedule, hourlyEnabled, err := parseBackupRetentionForm(r)
	if err != nil {
		http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/backup?error="+url.QueryEscape(err.Error()), http.StatusSeeOther)
		return
	}
	importSettings, err := parseImportSettingsForm(r)
	if err != nil {
		http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/backup?error="+url.QueryEscape(err.Error()), http.StatusSeeOther)
		return
	}
	cfg, err := config.Load(a.ConfigPath)
	if err == nil {
		err = config.SaveBackupSettings(a.ConfigPath, retention, cfg.Server.Restore)
	}
	if err == nil {
		err = config.SaveImportSettings(a.ConfigPath, importSettings)
	}
	if err == nil {
		daily := cfg.Scheduler.Tasks["backup_daily"]
		daily.Enabled = dailyEnabled
		daily.Schedule = dailySchedule
		err = a.updateSchedulerTask("backup_daily", &daily, daily.Enabled)
	}
	if err == nil {
		hourly := cfg.Scheduler.Tasks["backup_hourly"]
		hourly.Enabled = hourlyEnabled
		err = a.updateSchedulerTask("backup_hourly", &hourly, hourlyEnabled)
	}
	if err != nil {
		a.recordAudit(r, audit.Entry{Event: "backup.settings_updated", Category: "backup", Severity: "error", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Details: map[string]any{"error": err.Error()}, Result: "failure"})
		http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/backup?error="+url.QueryEscape(err.Error()), http.StatusSeeOther)
		return
	}
	a.recordAudit(r, audit.Entry{Event: "backup.settings_updated", Category: "backup", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Result: "success"})
	http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/backup?status=Backup+settings+saved", http.StatusSeeOther)
}

func (a *App) adminBackupPasswordPageAction(w http.ResponseWriter, r *http.Request) {
	a.adminBackupPasswordAction(w, r, false)
}

func (a *App) adminBackupPasswordRemovePageAction(w http.ResponseWriter, r *http.Request) {
	a.adminBackupPasswordAction(w, r, true)
}

func (a *App) adminBackupPasswordAction(w http.ResponseWriter, r *http.Request, remove bool) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if parseLimitedForm(w, r, 8192) != nil || !a.validSessionCSRF(r, session) {
		http.Error(w, "The form expired or could not be read.", http.StatusForbidden)
		return
	}
	password := r.FormValue("password")
	if !service.VerifyPassword(admin.PasswordHash, r.FormValue("current_password")) {
		http.Error(w, "Current password could not be verified.", http.StatusForbidden)
		return
	}
	if remove {
		if a.configSnapshot().Server.Compliance.AnyEnabled() {
			http.Error(w, "Compliance mode requires encrypted backups; the password cannot be removed.", http.StatusUnprocessableEntity)
			return
		}
		password = ""
	} else {
		if r.FormValue("remove") != "" || len(password) < 12 || len(password) > 4096 || password != r.FormValue("confirm_password") {
			http.Error(w, "Backup passwords must match and contain 12 to 4096 characters.", http.StatusUnprocessableEntity)
			return
		}
	}
	if err := config.SaveBackupPassword(a.ConfigPath, password); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.UpdateConfig(func(cfg *config.Config) {
		cfg.Server.Backup.EncryptionPassword = password
		cfg.Server.Backup.Encryption.Enabled = password != ""
	})
	event, status := "backup.password_updated", "Backup+encryption+password+saved"
	if remove {
		event, status = "backup.password_removed", "Backup+encryption+disabled"
	}
	a.recordAudit(r, audit.Entry{Event: event, Category: "backup", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Result: "success"})
	http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/backup?status="+status, http.StatusSeeOther)
}

func parseBackupRetentionForm(r *http.Request) (config.BackupRetentionConfig, bool, string, bool, error) {
	parseNumber := func(name string) (int, error) {
		value, err := strconv.Atoi(strings.TrimSpace(r.FormValue(name)))
		if err != nil {
			return 0, fmt.Errorf("%s must be a number", name)
		}
		return value, nil
	}
	maxBackups, err := parseNumber("backup.retention.max_backups")
	if err != nil {
		return config.BackupRetentionConfig{}, false, "", false, err
	}
	weekly, err := parseNumber("backup.retention.keep_weekly")
	if err != nil {
		return config.BackupRetentionConfig{}, false, "", false, err
	}
	monthly, err := parseNumber("backup.retention.keep_monthly")
	if err != nil {
		return config.BackupRetentionConfig{}, false, "", false, err
	}
	yearly, err := parseNumber("backup.retention.keep_yearly")
	if err != nil {
		return config.BackupRetentionConfig{}, false, "", false, err
	}
	maxTotalSize := strings.TrimSpace(r.FormValue("backup.retention.max_total_size"))
	if maxTotalSize == "" {
		return config.BackupRetentionConfig{}, false, "", false, errors.New("backup.retention.max_total_size is required")
	}
	dailyValues := r.Form["backup.enabled"]
	dailyValue := ""
	if len(dailyValues) > 0 {
		dailyValue = dailyValues[len(dailyValues)-1]
	}
	if dailyValue != "0" && dailyValue != "1" {
		return config.BackupRetentionConfig{}, false, "", false, errors.New("backup.enabled must be 0 or 1")
	}
	dailySchedule := strings.TrimSpace(r.FormValue("backup.schedule"))
	if dailySchedule == "" {
		return config.BackupRetentionConfig{}, false, "", false, errors.New("backup.schedule is required")
	}
	hourlyValues := r.Form["backup.hourly_enabled"]
	hourlyValue := ""
	if len(hourlyValues) > 0 {
		hourlyValue = hourlyValues[len(hourlyValues)-1]
	}
	if hourlyValue != "0" && hourlyValue != "1" {
		return config.BackupRetentionConfig{}, false, "", false, errors.New("backup.hourly_enabled must be 0 or 1")
	}
	retention := config.BackupRetentionConfig{MaxBackups: maxBackups, KeepWeekly: weekly, KeepMonthly: monthly, KeepYearly: yearly, MaxTotalSize: maxTotalSize}
	return retention, dailyValue == "1", dailySchedule, hourlyValue == "1", nil
}

func parseImportSettingsForm(r *http.Request) (config.ImportConfig, error) {
	parseNumber := func(name string) (int, error) {
		value, err := strconv.Atoi(strings.TrimSpace(r.FormValue(name)))
		if err != nil {
			return 0, fmt.Errorf("%s must be a number", name)
		}
		return value, nil
	}
	maxFiles, err := parseNumber("import.max_files")
	if err != nil {
		return config.ImportConfig{}, err
	}
	maxRatio, err := parseNumber("import.max_ratio")
	if err != nil {
		return config.ImportConfig{}, err
	}
	settings := config.ImportConfig{
		MaxArchiveSize:  strings.TrimSpace(r.FormValue("import.max_archive_size")),
		MaxExpandedSize: strings.TrimSpace(r.FormValue("import.max_expanded_size")),
		MaxFiles:        maxFiles,
		MaxFileSize:     strings.TrimSpace(r.FormValue("import.max_file_size")),
		MaxRatio:        maxRatio,
	}
	if settings.MaxArchiveSize == "" || settings.MaxExpandedSize == "" || settings.MaxFileSize == "" {
		return config.ImportConfig{}, errors.New("all import size limits are required")
	}
	return settings, nil
}

func (a *App) adminBackupDeletePageAction(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if parseLimitedForm(w, r, 4096) != nil || !a.validSessionCSRF(r, session) {
		http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/backup?error=The+form+expired+or+could+not+be+read", http.StatusSeeOther)
		return
	}
	name := chi.URLParam(r, "id")
	dependents, err := a.deleteAdminBackup(r, admin.Username, name)
	if errors.Is(err, errBackupBaseInUse) {
		message := "Backup is the base of retained incrementals: " + strings.Join(dependents, ", ")
		http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/backup?error="+url.QueryEscape(message), http.StatusSeeOther)
		return
	}
	if err != nil {
		http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/backup?error="+url.QueryEscape("Backup could not be deleted"), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/backup?status=Backup+deleted", http.StatusSeeOther)
}

func (a *App) deleteAdminBackup(r *http.Request, actor, name string) ([]string, error) {
	if _, err := backup.BackupFilePath(a.BackupDir, "usenexus", name); err != nil {
		return nil, errBackupNotFound
	}
	cfg, err := config.Load(a.ConfigPath)
	if err != nil {
		return nil, err
	}
	limits, err := backup.LimitsFromConfig(cfg.Server.Restore)
	if err != nil {
		return nil, err
	}
	dependents, err := backup.DependentIncrementals(a.BackupDir, "usenexus", name, cfg.Server.Backup.EncryptionPassword, limits)
	if err != nil {
		return nil, err
	}
	if len(dependents) > 0 {
		a.recordAudit(r, audit.Entry{Event: "backup.delete_rejected", Category: "backup", Severity: "warning", Actor: audit.Actor{Type: "admin", ID: actor}, Target: map[string]any{"type": "backup", "id": name}, Details: map[string]any{"filename": name, "dependent_incrementals": dependents}, Result: "rejected"})
		return dependents, errBackupBaseInUse
	}
	if err := backup.DeleteBackup(a.BackupDir, "usenexus", name); err != nil {
		return nil, errBackupNotFound
	}
	a.recordAudit(r, audit.Entry{Event: "backup.deleted", Category: "backup", Severity: "info", Actor: audit.Actor{Type: "admin", ID: actor}, Target: map[string]any{"type": "backup", "id": name}, Details: map[string]any{"filename": name}, Result: "success"})
	return nil, nil
}

func parseBackupAdminSettings(r *http.Request) (config.BackupRetentionConfig, config.RestoreConfig, error) {
	parseNumber := func(name string) (int, error) {
		value, err := strconv.Atoi(strings.TrimSpace(r.FormValue(name)))
		if err != nil {
			return 0, fmt.Errorf("%s must be a number", name)
		}
		return value, nil
	}
	maxBackups, err := parseNumber("max_backups")
	if err != nil {
		return config.BackupRetentionConfig{}, config.RestoreConfig{}, err
	}
	weekly, err := parseNumber("keep_weekly")
	if err != nil {
		return config.BackupRetentionConfig{}, config.RestoreConfig{}, err
	}
	monthly, err := parseNumber("keep_monthly")
	if err != nil {
		return config.BackupRetentionConfig{}, config.RestoreConfig{}, err
	}
	yearly, err := parseNumber("keep_yearly")
	if err != nil {
		return config.BackupRetentionConfig{}, config.RestoreConfig{}, err
	}
	files, err := parseNumber("max_files")
	if err != nil {
		return config.BackupRetentionConfig{}, config.RestoreConfig{}, err
	}
	pathLength, err := parseNumber("max_path_length")
	if err != nil {
		return config.BackupRetentionConfig{}, config.RestoreConfig{}, err
	}
	ratio, err := parseNumber("max_ratio")
	if err != nil {
		return config.BackupRetentionConfig{}, config.RestoreConfig{}, err
	}
	retention := config.BackupRetentionConfig{MaxBackups: maxBackups, KeepWeekly: weekly, KeepMonthly: monthly, KeepYearly: yearly, MaxTotalSize: strings.TrimSpace(r.FormValue("max_total_size"))}
	restore := config.RestoreConfig{MaxArchiveSize: strings.TrimSpace(r.FormValue("max_archive_size")), MaxExpandedSize: strings.TrimSpace(r.FormValue("max_expanded_size")), MaxFiles: files, MaxPathLength: pathLength, MaxFileSize: strings.TrimSpace(r.FormValue("max_file_size")), MaxRatio: ratio}
	return retention, restore, nil
}

func (a *App) createAdminBackup(ctx context.Context, cfg config.Config, password string) (result backup.FullBackupResult, resultErr error) {
	if a.Store == nil || a.ConfigPath == "" || a.BackupDir == "" {
		return backup.FullBackupResult{}, errors.New("backup service is unavailable")
	}
	if password == "" {
		password = cfg.Server.Backup.EncryptionPassword
	}
	if cfg.Server.Backup.Encryption.Enabled && password == "" {
		return backup.FullBackupResult{}, errors.New("an encryption password is required")
	}
	temporaryDir, err := backup.NewProjectTempDir("webappsgo", "usenexus")
	if err != nil {
		return backup.FullBackupResult{}, err
	}
	defer func() {
		if err := os.RemoveAll(temporaryDir); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("remove temporary admin backup directory: %w", err))
		}
	}()
	return backup.CreateApplicationBackup(ctx, backup.ApplicationRequest{ConfigDir: filepath.Dir(a.ConfigPath), DataDir: a.DataDir, BackupDir: a.BackupDir, Project: "usenexus", Version: a.version, CreatedBy: "admin", TempDir: temporaryDir, Password: password, Config: cfg, Store: a.Store})
}

func (a *App) adminBackupsAPI(w http.ResponseWriter, r *http.Request) {
	mutating := r.Method != http.MethodGet
	admin, ok := a.adminAPIRequest(w, r, mutating)
	if !ok {
		return
	}
	if strings.HasSuffix(r.URL.Path, "/backup/settings") {
		a.adminBackupSettingsAPI(w, r)
		return
	}
	if strings.HasSuffix(r.URL.Path, "/backup/test") && r.Method == http.MethodPost {
		var input struct {
			BackupFile string `json:"backup_file"`
			Password   string `json:"password" secret:"true"`
		}
		if err := decodeEmailAdminRequest(w, r, &input); err != nil || input.BackupFile == "" {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A valid backup_file is required.")
			return
		}
		if _, err := backup.BackupFilePath(a.BackupDir, "usenexus", input.BackupFile); err != nil {
			writeAPIError(w, http.StatusNotFound, "BACKUP_NOT_FOUND", "The requested backup was not found.")
			return
		}
		cfg, err := config.Load(a.ConfigPath)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		limits, err := backup.LimitsFromConfig(cfg.Server.Restore)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		contents, err := backup.ReadIncrementalPair(a.BackupDir, input.BackupFile, input.Password, limits)
		input.Password = ""
		if err == nil {
			tempDir, tempErr := backup.NewProjectTempDir("webappsgo", "usenexus")
			if tempErr != nil {
				a.internalError(w, r, tempErr)
				return
			}
			err = backup.VerifyDatabases(contents, filepath.Join(tempDir, "verification"))
			_ = os.RemoveAll(tempDir)
		}
		if err != nil {
			writeAPIError(w, http.StatusUnprocessableEntity, "BACKUP_VERIFICATION_FAILED", "The backup could not be verified.")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"backup_file": input.BackupFile, "verified": true}})
		return
	}
	if strings.HasSuffix(r.URL.Path, "/restore") && r.Method == http.MethodPost {
		var input adminRestoreInput
		if err := decodeEmailAdminRequest(w, r, &input); err != nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A valid restore request is required.")
			return
		}
		a.startAdminRestore(w, r, admin, input, "api")
		return
	}
	name := chi.URLParam(r, "id")
	if strings.HasSuffix(r.URL.Path, "/download") && r.Method == http.MethodGet {
		name = chi.URLParam(r, "id")
		file, err := backup.BackupFilePath(a.BackupDir, "usenexus", name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		opened, err := os.Open(file)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer func() {
			if closeErr := opened.Close(); closeErr != nil && a.Logger != nil {
				a.Logger.Error("close backup download", "backup", name, "error", closeErr)
			}
		}()
		info, err := opened.Stat()
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		w.Header().Set("Content-Type", mime.TypeByExtension(filepath.Ext(name)))
		w.Header().Set("Content-Disposition", "attachment; filename=\""+name+"\"")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		http.ServeContent(w, r, name, info.ModTime(), opened)
		return
	}
	if name == "" {
		switch r.Method {
		case http.MethodGet:
			files, err := backup.ListBackupFiles(a.BackupDir, "usenexus")
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				a.internalError(w, r, err)
				return
			}
			if files == nil {
				files = []backup.BackupFileInfo{}
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": files, "count": len(files)})
		case http.MethodPost:
			var input struct {
				Password string `json:"password" secret:"true"`
			}
			if err := decodeEmailAdminRequest(w, r, &input); err != nil {
				writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid backup request.")
				return
			}
			cfg, err := config.Load(a.ConfigPath)
			if err != nil {
				a.internalError(w, r, err)
				return
			}
			if cfg.Server.Backup.Encryption.Enabled && input.Password == "" {
				writeAPIError(w, http.StatusBadRequest, "VALIDATION_FAILED", "The backup password is required when encryption is enabled.")
				return
			}
			result, err := a.createAdminBackup(r.Context(), cfg, input.Password)
			if err != nil {
				a.recordAudit(r, audit.Entry{Event: "backup.failed", Category: "backup", Severity: "error", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Details: map[string]any{"error": err.Error()}, Result: "failure"})
				a.notifyAdmins(r.Context(), "backup_failed", "error", "Backup failed", "The requested backup could not be created. Review the backup page for details.", "/server/"+a.configSnapshot().Server.AdminPath+"/backup", true)
				writeAPIError(w, http.StatusUnprocessableEntity, "BACKUP_FAILED", "Backup creation failed.")
				return
			}
			a.recordAudit(r, audit.Entry{Event: "backup.created", Category: "backup", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"type": "backup", "id": result.Filename}, Details: map[string]any{"filename": result.Filename, "encrypted": result.Manifest.Encrypted, "verified": true}, Result: "success"})
			a.notifyAdmins(r.Context(), "backup_complete", "success", "Backup completed", "A verified backup was created successfully.", "/server/"+a.configSnapshot().Server.AdminPath+"/backup", true)
			writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": map[string]any{"filename": result.Filename, "encrypted": result.Manifest.Encrypted, "verified": true}})
		default:
			writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
		}
		return
	}
	switch r.Method {
	case http.MethodGet:
		files, err := backup.ListBackupFiles(a.BackupDir, "usenexus")
		if errors.Is(err, os.ErrNotExist) {
			http.NotFound(w, r)
			return
		}
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		for _, item := range files {
			if item.Name == name {
				writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": item})
				return
			}
		}
		http.NotFound(w, r)
	case http.MethodDelete:
		dependents, err := a.deleteAdminBackup(r, admin.Username, name)
		if errors.Is(err, errBackupBaseInUse) {
			writeJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": "BACKUP_BASE_IN_USE", "message": "The backup is the base of a retained incremental and cannot be deleted.", "details": map[string]any{"backup_id": name, "dependent_incrementals": dependents}})
			return
		}
		if errors.Is(err, errBackupNotFound) {
			http.NotFound(w, r)
			return
		}
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"status": "deleted"}})
	default:
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
	}
}

func (a *App) adminBackupSettingsAPI(w http.ResponseWriter, r *http.Request) {
	cfg := a.configSnapshot()
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"settings": backupAdminSettings(cfg)}})
		return
	}
	if r.Method != http.MethodPatch {
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
		return
	}
	cfg, err := config.Load(a.ConfigPath)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	type retentionPatch struct {
		MaxBackups   *int    `json:"max_backups"`
		KeepWeekly   *int    `json:"keep_weekly"`
		KeepMonthly  *int    `json:"keep_monthly"`
		KeepYearly   *int    `json:"keep_yearly"`
		MaxTotalSize *string `json:"max_total_size"`
	}
	var input struct {
		Backup *struct {
			Enabled       *bool           `json:"enabled"`
			Schedule      *string         `json:"schedule"`
			HourlyEnabled *bool           `json:"hourly_enabled"`
			Retention     *retentionPatch `json:"retention"`
			Encryption    *struct {
				Enabled *bool `json:"enabled"`
			} `json:"encryption"`
		} `json:"backup"`
		Import *struct {
			MaxArchiveSize  *string `json:"max_archive_size"`
			MaxExpandedSize *string `json:"max_expanded_size"`
			MaxFiles        *int    `json:"max_files"`
			MaxFileSize     *string `json:"max_file_size"`
			MaxRatio        *int    `json:"max_ratio"`
		} `json:"import"`
	}
	if err := decodeEmailAdminRequest(w, r, &input); err != nil || input.Backup == nil && input.Import == nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A backup or import settings object is required.")
		return
	}
	if input.Backup != nil && input.Backup.Encryption != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "backup.encryption.enabled is derived and cannot be changed.")
		return
	}
	if input.Backup != nil {
		retention := cfg.Server.Backup.Retention
		if values := input.Backup.Retention; values != nil {
			if values.MaxBackups != nil {
				retention.MaxBackups = *values.MaxBackups
			}
			if values.KeepWeekly != nil {
				retention.KeepWeekly = *values.KeepWeekly
			}
			if values.KeepMonthly != nil {
				retention.KeepMonthly = *values.KeepMonthly
			}
			if values.KeepYearly != nil {
				retention.KeepYearly = *values.KeepYearly
			}
			if values.MaxTotalSize != nil {
				retention.MaxTotalSize = *values.MaxTotalSize
			}
			if err := config.SaveBackupSettings(a.ConfigPath, retention, cfg.Server.Restore); err != nil {
				writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Backup settings are invalid.")
				return
			}
		}
		if input.Backup.Enabled != nil || input.Backup.Schedule != nil {
			daily := cfg.Scheduler.Tasks["backup_daily"]
			if input.Backup.Enabled != nil {
				daily.Enabled = *input.Backup.Enabled
			}
			if input.Backup.Schedule != nil {
				daily.Schedule = *input.Backup.Schedule
			}
			if err := a.updateSchedulerTask("backup_daily", &daily, daily.Enabled); err != nil {
				writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Daily backup settings are invalid or unavailable.")
				return
			}
		}
		if input.Backup.HourlyEnabled != nil {
			hourly := cfg.Scheduler.Tasks["backup_hourly"]
			hourly.Enabled = *input.Backup.HourlyEnabled
			if err := a.updateSchedulerTask("backup_hourly", &hourly, hourly.Enabled); err != nil {
				writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Hourly backup settings are invalid or unavailable.")
				return
			}
		}
	}
	if values := input.Import; values != nil {
		settings := cfg.Server.Import
		if values.MaxArchiveSize != nil {
			settings.MaxArchiveSize = *values.MaxArchiveSize
		}
		if values.MaxExpandedSize != nil {
			settings.MaxExpandedSize = *values.MaxExpandedSize
		}
		if values.MaxFiles != nil {
			settings.MaxFiles = *values.MaxFiles
		}
		if values.MaxFileSize != nil {
			settings.MaxFileSize = *values.MaxFileSize
		}
		if values.MaxRatio != nil {
			settings.MaxRatio = *values.MaxRatio
		}
		if err := config.SaveImportSettings(a.ConfigPath, settings); err != nil {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
			return
		}
		a.updateConfig(func(cfg *appConfig) {
			cfg.Server.Import = settings
		})
	}
	updated, err := config.Load(a.ConfigPath)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	updated.Scheduler = a.configSnapshot().Scheduler
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"settings": backupAdminSettings(updated)}})
}

func backupAdminSettings(cfg config.Config) map[string]any {
	daily := cfg.Scheduler.Tasks["backup_daily"]
	hourly := cfg.Scheduler.Tasks["backup_hourly"]
	return map[string]any{
		"backup": map[string]any{
			"enabled":        daily.Enabled,
			"schedule":       daily.Schedule,
			"hourly_enabled": hourly.Enabled,
			"retention":      backupRetentionSettings(cfg.Server.Backup.Retention),
			"encryption":     map[string]any{"enabled": cfg.Server.Backup.Encryption.Enabled},
		},
		"import": map[string]any{
			"max_archive_size":  cfg.Server.Import.MaxArchiveSize,
			"max_expanded_size": cfg.Server.Import.MaxExpandedSize,
			"max_files":         cfg.Server.Import.MaxFiles,
			"max_file_size":     cfg.Server.Import.MaxFileSize,
			"max_ratio":         cfg.Server.Import.MaxRatio,
		},
	}
}

func backupRetentionSettings(retention config.BackupRetentionConfig) map[string]any {
	return map[string]any{
		"max_backups":    retention.MaxBackups,
		"keep_weekly":    retention.KeepWeekly,
		"keep_monthly":   retention.KeepMonthly,
		"keep_yearly":    retention.KeepYearly,
		"max_total_size": retention.MaxTotalSize,
	}
}

var backupAdminPageTemplate = template.Must(template.New("backup-admin-page").Parse(`<!doctype html>
<html lang="{{.Lang}}" dir="{{.Dir}}" class="theme-{{.Theme}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="dark light"><title>Backup and restore · usenexus</title><link rel="stylesheet" href="/static/css/common.css"><link rel="stylesheet" href="/static/css/components.css"><link rel="stylesheet" href="/static/css/admin.css"></head><body><a class="skip-link" href="#main-content">Skip to main content</a><a class="skip-link" href="#admin-navigation">Skip to navigation</a><input type="checkbox" id="nav-toggle" class="nav-checkbox" aria-label="Toggle administration navigation"><header class="topbar"><label for="nav-toggle" class="nav-toggle" aria-label="Toggle administration navigation">☰</label><a href="/server/{{.AdminPath}}" class="site-brand">usenexus</a><span class="status status-ok" aria-label="Signed in as {{.Username}}">{{.Username}}</span><form method="post" action="/server/auth/logout"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><button class="btn btn-secondary" type="submit">Sign out</button></form></header><div class="grid"><nav id="admin-navigation" class="sidebar" aria-label="Administration"><label for="nav-toggle" class="nav-toggle" aria-label="Close administration navigation">Close</label><a class="dropdown-item" href="/server/{{.AdminPath}}">Dashboard</a><strong>Server</strong><a class="dropdown-item" href="/server/{{.AdminPath}}/groups">Groups</a><a class="dropdown-item" href="/server/{{.AdminPath}}/users">Users</a><a class="dropdown-item" href="/server/{{.AdminPath}}/domains">Domains</a><a class="dropdown-item" href="/server/{{.AdminPath}}/scheduler">Scheduler</a><a class="dropdown-item" href="/server/{{.AdminPath}}/email">Email</a><a class="dropdown-item" href="/server/{{.AdminPath}}/backup">Backup</a><a class="dropdown-item" href="/server/{{.AdminPath}}/info">Information</a><strong>Security</strong><a class="dropdown-item" href="/server/{{.AdminPath}}/security/ratelimit">Rate limits</a><a class="dropdown-item" href="/server/{{.AdminPath}}/network/geoip">GeoIP</a><a class="dropdown-item" href="/server/{{.AdminPath}}/logs/audit">Audit log</a><a class="dropdown-item" href="/server/{{.AdminPath}}/peers">NNTP peers</a><a class="dropdown-item" href="/server/{{.AdminPath}}/peer-controls">Peer control review</a></nav><main id="main-content" class="site-main"><div class="container container-lg"><header class="page-header"><h1 class="page-title">Backup and restore</h1></header><p>Signed in as {{.Username}}</p>{{if .Status}}<p role="status">{{.Status}}</p>{{end}}{{if .Error}}<p role="alert" class="error">{{.Error}}</p>{{end}}{{if .Warning}}<p role="status">{{.Warning}}</p>{{end}}{{if and .ComplianceEnabled (not .PasswordConfigured)}}<section class="section-card" aria-labelledby="encryption-warning"><h2 id="encryption-warning">Backup password required</h2><p>Compliance mode requires encrypted backups. Set a backup password before creating one.</p></section>{{else if not .PasswordConfigured}}<section class="section-card" aria-labelledby="encryption-warning"><h2 id="encryption-warning">Backup encryption is not configured</h2><p>Backups are unencrypted and contain server configuration, data, and administrator credentials.</p></section>{{end}}
<section class="section-card" aria-labelledby="backup-encryption-heading"><h2 id="backup-encryption-heading">Encryption</h2><p>{{if .PasswordConfigured}}Scheduled backups are encrypted. The password is never shown here.{{else}}Encryption is not configured.{{end}}</p><form method="post" action="/server/{{.AdminPath}}/backup/password"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="backup-current-password">Current administrator password</label><input id="backup-current-password" name="current_password" type="password" autocomplete="current-password" required><label for="backup-scheduled-password">New backup encryption password</label><input id="backup-scheduled-password" name="password" type="password" autocomplete="new-password" minlength="12" maxlength="4096" required><label for="backup-scheduled-password-confirm">Confirm backup encryption password</label><input id="backup-scheduled-password-confirm" name="confirm_password" type="password" autocomplete="new-password" minlength="12" maxlength="4096" required><button class="btn btn-primary" type="submit">Save backup encryption password</button></form>{{if .PasswordConfigured}}{{if not .ComplianceEnabled}}<p>Removing the password affects new backups; existing encrypted archives still need their original passwords.</p><form method="post" action="/server/{{.AdminPath}}/backup/password/remove"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="backup-remove-current-password">Current administrator password</label><input id="backup-remove-current-password" name="current_password" type="password" autocomplete="current-password" required><button class="btn btn-danger" type="submit">Remove scheduled backup password</button></form>{{end}}{{end}}</section>
<section class="section-card" aria-labelledby="backup-schedule-heading"><h2 id="backup-schedule-heading">Backup schedule and retention</h2><p><a href="/server/{{.AdminPath}}/scheduler">Manage the daily backup schedule</a></p><form method="post" action="/server/{{.AdminPath}}/backup/settings"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="backup.enabled" value="0"><label><input type="checkbox" name="backup.enabled" value="1" {{if .DailyEnabled}}checked{{end}}> Enable scheduled daily backups</label><label for="daily-backup-schedule">Daily backup schedule</label><input id="daily-backup-schedule" name="backup.schedule" value="{{.DailySchedule}}" required><input type="hidden" name="backup.hourly_enabled" value="0"><label><input type="checkbox" name="backup.hourly_enabled" value="1" {{if .HourlyEnabled}}checked{{end}}> Enable hourly cumulative incrementals</label><label for="max-backups">Daily full backups to keep (at least 1)</label><input id="max-backups" name="backup.retention.max_backups" type="number" min="1" max="365" required value="{{.Retention.MaxBackups}}"><label for="keep-weekly">Weekly backups</label><input id="keep-weekly" name="backup.retention.keep_weekly" type="number" min="0" max="52" required value="{{.Retention.KeepWeekly}}"><label for="keep-monthly">Monthly backups</label><input id="keep-monthly" name="backup.retention.keep_monthly" type="number" min="0" max="12" required value="{{.Retention.KeepMonthly}}"><label for="keep-yearly">Yearly backups</label><input id="keep-yearly" name="backup.retention.keep_yearly" type="number" min="0" max="10" required value="{{.Retention.KeepYearly}}"><label for="max-total-size">Maximum total size</label><input id="max-total-size" name="backup.retention.max_total_size" required value="{{.Retention.MaxTotalSize}}"><button type="submit">Save backup settings</button></form><p>Restore limits: maximum archive size {{.Restore.MaxArchiveSize}}, expanded size {{.Restore.MaxExpandedSize}}, files {{.Restore.MaxFiles}}, path length {{.Restore.MaxPathLength}}, file size {{.Restore.MaxFileSize}}, and compression ratio {{.Restore.MaxRatio}}.</p><h3>Import limits</h3><label for="import-max-archive-size">Maximum import archive size</label><input class="input" id="import-max-archive-size" name="import.max_archive_size" required value="{{.Import.MaxArchiveSize}}"><label for="import-max-expanded-size">Maximum expanded import size</label><input class="input" id="import-max-expanded-size" name="import.max_expanded_size" required value="{{.Import.MaxExpandedSize}}"><label for="import-max-files">Maximum import files</label><input class="input" id="import-max-files" name="import.max_files" type="number" min="1" required value="{{.Import.MaxFiles}}"><label for="import-max-file-size">Maximum import file size</label><input class="input" id="import-max-file-size" name="import.max_file_size" required value="{{.Import.MaxFileSize}}"><label for="import-max-ratio">Maximum import compression ratio</label><input class="input" id="import-max-ratio" name="import.max_ratio" type="number" min="1" required value="{{.Import.MaxRatio}}"></section>
<section class="section-card" aria-labelledby="backup-create-heading"><h2 id="backup-create-heading">Create backup</h2><p>The archive is verified before it is reported as complete.</p><form method="post" action="/server/{{.AdminPath}}/backup"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="backup-password">Password (optional; encrypts this archive)</label><input id="backup-password" name="password" type="password" autocomplete="new-password" maxlength="4096"><button type="submit">Create and verify backup now</button></form></section><section class="section-card" aria-labelledby="restore-backup-heading"><h2 id="restore-backup-heading">Restore backup</h2><p>The archive is verified before the server enters maintenance. The server restarts after applying the restore.</p>{{if .Files}}<form method="post" action="/server/{{.AdminPath}}/backup/restore"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="restore-backup-file">Backup archive</label><select class="input" id="restore-backup-file" name="backup_file" required>{{range .Files}}<option value="{{.Name}}">{{.Name}} · {{if .Encrypted}}Encrypted{{else}}Unencrypted{{end}}</option>{{end}}</select><label for="restore-backup-password">Backup password (for encrypted archives)</label><input class="input" id="restore-backup-password" name="password" type="password" autocomplete="current-password" maxlength="4096"><label for="restore-new-scheduled-password">New scheduled-backup password (required for encrypted archives)</label><input class="input" id="restore-new-scheduled-password" name="scheduled_backup_password" type="password" autocomplete="new-password" maxlength="4096"><label for="restore-confirmation">Type RESTORE to confirm</label><input class="input" id="restore-confirmation" name="confirm" required autocomplete="off"><button class="btn btn-danger" type="submit">Verify and restore</button></form>{{else}}<p>Create or copy a backup archive before restoring.</p>{{end}}</section><section class="section-card" aria-labelledby="backup-list-heading"><h2 id="backup-list-heading">Existing backups</h2>{{if .Files}}<div class="table-wrapper"><table class="data-table"><thead><tr><th scope="col">File</th><th scope="col">Type</th><th scope="col">Encryption</th><th scope="col">Size</th><th scope="col">Modified</th><th scope="col">Actions</th></tr></thead><tbody>{{range .Files}}<tr><th scope="row"><a href="/api/{{$.APIVersion}}/server/{{$.AdminPath}}/backup/{{.Name}}/download">{{.Name}}</a></th><td>{{.Type}}</td><td>{{if .Encrypted}}Encrypted{{else}}Unencrypted{{end}}</td><td>{{.Size}} bytes</td><td>{{.ModifiedAt}}</td><td><form method="post" action="/server/{{$.AdminPath}}/backup/{{.Name}}/delete"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><button type="submit">Delete backup</button></form></td></tr>{{end}}</tbody></table></div>{{else}}<p>No backup archives are available.</p>{{end}}</section></div></main></div><footer class="admin-footer"><div class="admin-footer-content"><span><a href="/server/{{.AdminPath}}/info">usenexus server information</a></span><span class="admin-footer-separator">·</span><span>Server administration</span></div></footer></body></html>`))
