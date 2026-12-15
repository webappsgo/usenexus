package server

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/store"
	"github.com/webappsgo/usenexus/src/updater"
)

func (a *App) adminUpdatesAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := a.adminAPIRequest(w, r, r.Method != http.MethodGet)
	if !ok {
		return
	}
	base := "/api/" + a.configSnapshot().Server.APIVersion + "/server/" + a.configSnapshot().Server.AdminPath + "/updates"
	if r.URL.Path == base {
		switch r.Method {
		case http.MethodGet:
			settings := a.configSnapshot().Server.Update
			current := a.version
			if current == "" {
				current = "devel"
			}
			state, hasState, err := a.Store.ReadUpdateCheckState(r.Context())
			if err != nil {
				a.internalError(w, r, err)
				return
			}
			latest, available, checkedAt := current, false, time.Time{}
			if hasState && state.CurrentVersion == current {
				latest, available, checkedAt = state.LatestVersion, state.Available, state.CheckedAt
			}
			pending, _ := a.pendingRestartState()
			staged := ""
			if dataDir := strings.TrimSpace(a.DataDir); dataDir != "" {
				stageDir := filepath.Join(dataDir, "update")
				if info, err := os.Lstat(filepath.Join(stageDir, "version")); err == nil && info.Mode().IsRegular() {
					if content, err := os.ReadFile(filepath.Join(stageDir, "version")); err == nil {
						staged = strings.TrimSpace(string(content))
					}
				}
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"current": current, "latest": latest, "channel": settings.Branch, "update_available": available, "checked_at": checkedAt, "staged_version": staged, "pending_update": pending}})
		case http.MethodPatch:
			a.patchAdminUpdateSettings(w, r, admin)
		default:
			w.Header().Set("Allow", "GET, PATCH")
			writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
		}
		return
	}
	switch strings.TrimPrefix(r.URL.Path, base+"/") {
	case "check":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use POST to check for updates.")
			return
		}
		a.checkAdminUpdate(w, r)
	case "apply":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use POST to apply an update.")
			return
		}
		a.applyAdminUpdate(w, r, admin)
	case "dismiss":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use POST to dismiss an update.")
			return
		}
		var request struct {
			Version string `json:"version"`
		}
		if err := decodeAdminSecurityJSON(w, r, &request); err != nil || strings.TrimSpace(request.Version) == "" || len(request.Version) > 100 || strings.ContainsAny(request.Version, "\x00\r\n") {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "A valid update version is required.")
			return
		}
		preferences, err := a.Store.AdminPreferencesByID(r.Context(), admin.ID)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		preferences.UpdateDismissedVersion = request.Version
		if err := a.Store.SaveAdminPreferences(r.Context(), admin.ID, preferences); err != nil {
			a.internalError(w, r, err)
			return
		}
		a.recordAudit(r, audit.Entry{Event: "admin.update_dismissed", Category: "update", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Details: map[string]any{"version": request.Version}, Result: "success"})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "version": request.Version})
	default:
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Update operation not found.")
	}
}

func (a *App) patchAdminUpdateSettings(w http.ResponseWriter, r *http.Request, admin store.Admin) {
	var input map[string]json.RawMessage
	if err := decodeAdminSecurityJSON(w, r, &input); err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid update settings.")
		return
	}
	settings := a.configSnapshot().Server.Update
	if settings.Branch == "" {
		settings.Branch = "stable"
	}
	for key, raw := range input {
		switch key {
		case "branch":
			if json.Unmarshal(raw, &settings.Branch) != nil {
				writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Branch must be a string.")
				return
			}
		case "auto_install":
			if json.Unmarshal(raw, &settings.AutoInstall) != nil {
				writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Auto install must be a boolean.")
				return
			}
		case "defer_days":
			if json.Unmarshal(raw, &settings.DeferDays) != nil {
				writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Defer days must be an integer.")
				return
			}
		case "cli_min_version":
			if json.Unmarshal(raw, &settings.CLIMinVersion) != nil {
				writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "CLI minimum version must be a string.")
				return
			}
		case "agent_min_version":
			if json.Unmarshal(raw, &settings.AgentMinVersion) != nil {
				writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Agent minimum version must be a string.")
				return
			}
		default:
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Unknown update setting.")
			return
		}
	}
	if err := config.ValidateUpdateSettings(settings); err != nil {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
		return
	}
	if strings.TrimSpace(a.ConfigPath) == "" {
		writeAPIError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Update settings cannot be saved by this server process.")
		return
	}
	if err := config.SaveUpdateSettings(a.ConfigPath, settings); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.updateConfig(func(cfg *appConfig) { cfg.Server.Update = settings })
	a.recordAudit(r, audit.Entry{Event: "admin.update_settings_updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Result: "success"})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": settings})
}

func (a *App) checkAdminUpdate(w http.ResponseWriter, r *http.Request) {
	settings := a.configSnapshot().Server.Update
	if settings.Branch == "" {
		settings.Branch = "stable"
	}
	current := a.version
	if current == "" {
		current = "devel"
	}
	buildEpoch := "0"
	if built, err := time.Parse(time.RFC3339, a.buildDate); err == nil {
		buildEpoch = strconv.FormatInt(built.Unix(), 10)
	}
	release, err := updater.NewClient().CheckForUpdate(r.Context(), current, settings.Branch, buildEpoch)
	if err != nil {
		writeAPIError(w, http.StatusBadGateway, "UPDATE_CHECK_FAILED", "The release check failed; the last successful result was retained.")
		return
	}
	latest, available := current, false
	if release != nil {
		latest, available = release.TagName, true
	}
	state := store.UpdateCheckState{Channel: settings.Branch, CurrentVersion: current, LatestVersion: latest, Available: available, CheckedAt: time.Now().UTC()}
	if err := a.Store.SaveUpdateCheckState(r.Context(), state); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.recordAudit(r, audit.Entry{Event: "update.check_completed", Category: "update", Severity: "info", Actor: audit.Actor{Type: "admin"}, Details: map[string]any{"channel": settings.Branch, "latest_version": latest, "update_available": available}, Result: "success"})
	writeJSON(w, http.StatusOK, map[string]any{"current": current, "latest": latest, "channel": settings.Branch, "update_available": available})
}

func (a *App) applyAdminUpdate(w http.ResponseWriter, r *http.Request, admin store.Admin) {
	if !a.startedElevated {
		writeAPIError(w, http.StatusConflict, "NOT_ELEVATED", "The server was not started elevated. Run the manual update command from an elevated prompt.")
		return
	}
	if strings.TrimSpace(a.DataDir) == "" {
		writeAPIError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Update staging is unavailable.")
		return
	}
	a.restartStateMu.RLock()
	hasRestart := a.restartSignal != nil
	a.restartStateMu.RUnlock()
	if !hasRestart {
		writeAPIError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "The server runtime cannot accept a restart request.")
		return
	}
	settings := a.configSnapshot().Server.Update
	current := a.version
	if current == "" {
		current = "devel"
	}
	buildEpoch := "0"
	if built, err := time.Parse(time.RFC3339, a.buildDate); err == nil {
		buildEpoch = strconv.FormatInt(built.Unix(), 10)
	}
	release, err := updater.NewClient().CheckForUpdate(r.Context(), current, settings.Branch, buildEpoch)
	if err != nil || release == nil {
		writeAPIError(w, http.StatusConflict, "NO_UPDATE_AVAILABLE", "No verified update is available to apply.")
		return
	}
	client := updater.NewClient()
	if err := client.Stage(r.Context(), release, a.DataDir); err != nil {
		writeAPIError(w, http.StatusBadGateway, "UPDATE_STAGE_FAILED", "The release could not be verified and staged.")
		return
	}
	if !a.RequestRestart() {
		writeAPIError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "The server runtime cannot accept a restart request.")
		return
	}
	a.recordAudit(r, audit.Entry{Event: "update.staged", Category: "update", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Details: map[string]any{"version": release.TagName}, Result: "success"})
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "version": release.TagName, "restart_requested": true})
}
