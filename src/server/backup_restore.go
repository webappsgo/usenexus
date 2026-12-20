package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/backup"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/paths"
	"github.com/webappsgo/usenexus/src/server/store"
)

type adminRestoreInput struct {
	BackupFile           string `json:"backup_file"`
	Password             string `json:"password" secret:"true"`
	NewScheduledPassword string `json:"scheduled_backup_password" secret:"true"`
	Confirmation         string `json:"confirm"`
}

var errScheduledBackupPasswordRequired = errors.New("a new scheduled backup password is required for encrypted restore")

func (a *App) verifyAdminRestore(ctx context.Context, input adminRestoreInput) (result config.Config, resultErr error) {
	if strings.TrimSpace(input.BackupFile) == "" || input.Confirmation != "RESTORE" {
		return config.Config{}, errors.New("a backup file and exact RESTORE confirmation are required")
	}
	if a.Store == nil {
		return config.Config{}, errors.New("database store is unavailable")
	}
	current, err := config.Load(a.ConfigPath)
	if err != nil {
		return config.Config{}, fmt.Errorf("load current configuration: %w", err)
	}
	if _, err := backup.BackupFilePath(a.BackupDir, "usenexus", input.BackupFile); err != nil {
		return config.Config{}, err
	}
	limits, err := backup.LimitsFromConfig(current.Server.Restore)
	if err != nil {
		return config.Config{}, err
	}
	contents, err := backup.ReadIncrementalPair(a.BackupDir, input.BackupFile, input.Password, limits)
	input.Password = ""
	if err != nil {
		return config.Config{}, fmt.Errorf("verify backup: %w", err)
	}
	if contents.Manifest.Encrypted && input.NewScheduledPassword == "" {
		return config.Config{}, errScheduledBackupPasswordRequired
	}
	defer func() {
		for _, data := range contents.Files {
			clear(data)
		}
	}()
	if _, ok := contents.Files["server.yml"]; !ok {
		return config.Config{}, errors.New("backup is missing server.yml")
	}
	if _, ok := contents.Files["app_secrets.json"]; !ok {
		return config.Config{}, errors.New("backup is missing app_secrets.json")
	}
	tempDir, err := backup.NewProjectTempDir("webappsgo", "usenexus-restore-verify")
	if err != nil {
		return config.Config{}, err
	}
	defer func() {
		if err := os.RemoveAll(tempDir); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("remove restore verification directory: %w", err))
		}
	}()
	staging := filepath.Join(tempDir, "contents")
	if err := backup.ExtractWithLimits(contents, staging, limits); err != nil {
		return config.Config{}, fmt.Errorf("extract verified backup: %w", err)
	}
	if err := backup.VerifyDatabases(contents, filepath.Join(tempDir, "database-check")); err != nil {
		return config.Config{}, fmt.Errorf("verify backup databases: %w", err)
	}
	stagedPath := filepath.Join(staging, "server.yml")
	staged, err := config.Load(stagedPath)
	if err != nil {
		return config.Config{}, fmt.Errorf("validate backup configuration: %w", err)
	}
	if current.Server.OperatorToken != "" {
		if err := config.SaveServerOperatorToken(stagedPath, current.Server.OperatorToken); err != nil {
			return config.Config{}, fmt.Errorf("validate preserved operator token: %w", err)
		}
	}
	if contents.Manifest.Encrypted {
		if input.NewScheduledPassword == "" {
			return config.Config{}, errors.New("a new scheduled backup password is required for encrypted restore")
		}
		if err := config.SaveBackupPassword(stagedPath, input.NewScheduledPassword); err != nil {
			return config.Config{}, fmt.Errorf("validate new scheduled backup password: %w", err)
		}
	}
	return staged, nil
}

func (a *App) prepareAdminRestore(ctx context.Context, admin store.Admin, input adminRestoreInput, source string) (RestoreJob, error) {
	if _, err := a.verifyAdminRestore(ctx, input); err != nil {
		return nil, err
	}
	current, err := config.Load(a.ConfigPath)
	if err != nil {
		return nil, err
	}
	request := backup.ApplicationRestoreRequest{
		ProjectOrg: "webappsgo",
		Paths: paths.Paths{
			Config: filepath.Dir(a.ConfigPath), Data: a.DataDir, DB: a.Store.DataDirectory(), Backup: a.BackupDir,
		},
		Project: "usenexus", Version: a.version, Filename: input.BackupFile,
		BackupPassword: input.Password, NewScheduledPassword: input.NewScheduledPassword,
		CurrentOperatorToken: current.Server.OperatorToken, CurrentConfig: current,
	}
	input.Password = ""
	input.NewScheduledPassword = ""
	entry := audit.Entry{
		Event: "backup.restore_started", Category: "backup", Severity: "warning",
		Actor: audit.Actor{Type: "admin", ID: admin.ID}, Source: source,
		Details: map[string]any{"filename": request.Filename}, Result: "success",
	}
	a.recordAudit(nil, entry)
	return func(restoreCtx context.Context) error {
		defer func() {
			request.BackupPassword = ""
			request.NewScheduledPassword = ""
		}()
		if err := a.Store.Close(); err != nil {
			a.Logger.Error("close stores before backup restore", "error", err)
			auditEntry := entry
			auditEntry.Event, auditEntry.Result, auditEntry.Reason = "backup.restore_failed", "failure", "database_close_failed"
			a.recordAudit(nil, auditEntry)
			return err
		}
		_, restoreErr := backup.RestoreApplication(restoreCtx, request)
		if restoreErr != nil {
			a.Logger.Error("in-service backup restore failed", "filename", request.Filename, "error", restoreErr)
			auditEntry := entry
			auditEntry.Event, auditEntry.Result, auditEntry.Reason = "backup.restore_failed", "failure", "restore_failed"
			a.recordAudit(nil, auditEntry)
			return restoreErr
		} else {
			auditEntry := entry
			auditEntry.Event = "backup.restored"
			a.recordAudit(nil, auditEntry)
		}
		return nil
	}, nil
}

func (a *App) startAdminRestore(w http.ResponseWriter, r *http.Request, admin store.Admin, input adminRestoreInput, source string) {
	archivePasswordProvided := input.Password != ""
	start, err := a.prepareAdminRestore(r.Context(), admin, input, source)
	input.Password = ""
	input.NewScheduledPassword = ""
	if err != nil {
		if source == "api" {
			if strings.TrimSpace(input.BackupFile) == "" || input.Confirmation != "RESTORE" || (strings.HasSuffix(strings.ToLower(input.BackupFile), ".enc") && !archivePasswordProvided) {
				writeAPIError(w, http.StatusBadRequest, "VALIDATION_FAILED", "A backup file, required password, and exact RESTORE confirmation are required.")
				return
			}
			if errors.Is(err, errScheduledBackupPasswordRequired) {
				writeAPIError(w, http.StatusBadRequest, "SCHEDULED_BACKUP_PASSWORD_REQUIRED", "An encrypted restore requires a new scheduled-backup password.")
				return
			}
			writeAPIError(w, http.StatusUnprocessableEntity, "BACKUP_RESTORE_REJECTED", "The backup could not be verified or restore authorization was invalid.")
			return
		}
		http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/backup?error=The+backup+could+not+be+verified", http.StatusSeeOther)
		return
	}
	if !a.QueueRestore(start) {
		if source == "api" {
			writeAPIError(w, http.StatusServiceUnavailable, "RESTORE_UNAVAILABLE", "The runtime cannot safely stop its listeners for restore.")
			return
		}
		http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/backup?error=The+runtime+cannot+safely+stop+its+listeners", http.StatusSeeOther)
		return
	}
	if source == "api" {
		writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "data": map[string]string{"status": "maintenance", "message": "Verified restore accepted; the server is entering maintenance."}})
	} else {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusAccepted)
		page := `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta http-equiv="refresh" content="5;url=/server/` + a.configSnapshot().Server.AdminPath + `/backup"><title>Restoring backup · usenexus</title></head><body><main id="main-content" class="site-main"><h1>Restore accepted</h1><p>The verified restore is starting. This page will reload when the server is available.</p></main></body></html>`
		_, _ = w.Write([]byte(page))
	}
	if flusher, ok := w.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (a *App) adminBackupRestorePageAction(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if parseLimitedForm(w, r, 16384, "password", "scheduled_backup_password") != nil || !a.validSessionCSRF(r, session) {
		http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/backup?error=The+form+expired+or+could+not+be+read", http.StatusSeeOther)
		return
	}
	a.startAdminRestore(w, r, admin, adminRestoreInput{
		BackupFile: strings.TrimSpace(r.FormValue("backup_file")), Password: r.FormValue("password"),
		NewScheduledPassword: r.FormValue("scheduled_backup_password"), Confirmation: r.FormValue("confirm"),
	}, "web")
}
