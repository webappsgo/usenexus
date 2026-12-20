package server

import (
	"context"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/common/i18n"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/scheduler"
	"github.com/webappsgo/usenexus/src/server/store"
)

type schedulerPageTask struct {
	ID         string
	Label      string
	Type       string
	Schedule   string
	Enabled    bool
	Status     string
	LastRun    string
	NextRun    string
	RunCount   int64
	FailCount  int64
	CanDisable bool
}

type schedulerPageData struct {
	Username         string
	AdminPath        string
	CSRF             string
	Theme            string
	Lang             string
	Dir              string
	NextTheme        string
	ThemeIcon        string
	GuestCSRF        string
	Tasks            []schedulerPageTask
	History          []store.SchedulerRun
	SelectedTask     string
	SelectedType     string
	SelectedSchedule string
	SelectedEnabled  bool
	StatusMessage    string
	ErrorMessage     string
}

func (a *App) adminSchedulerPage(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	tasks, err := a.Store.SchedulerTasks(r.Context())
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	selected := chi.URLParam(r, "id")
	data := a.schedulerPageData(w, r, admin.Username, session, tasks, selected)
	if selected != "" {
		configTaskID := strings.SplitN(selected, "@", 2)[0]
		for _, task := range tasks {
			if task.ID != selected {
				continue
			}
			data.SelectedType = task.TaskType
			settings := a.schedulerTaskSettingsValue(configTaskID)
			data.SelectedSchedule = settings.Schedule
			data.SelectedEnabled = task.Enabled
			break
		}
		if data.SelectedSchedule == "" {
			http.NotFound(w, r)
			return
		}
		data.History, err = a.Store.SchedulerHistory(r.Context(), selected)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := schedulerPageTemplate.Execute(w, data); err != nil {
		a.Logger.Error("render scheduler page", "request_id", RequestIDFromContext(r.Context()), "error", err)
	}
}

func (a *App) adminSchedulerPageAction(w http.ResponseWriter, r *http.Request) {
	session, _, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if parseLimitedForm(w, r, 8192) != nil || !a.validSessionCSRF(r, session) {
		http.Error(w, "The form expired or could not be read.", http.StatusForbidden)
		return
	}
	taskID := chi.URLParam(r, "id")
	var err error
	action := r.FormValue("action")
	if action == "" {
		action = path.Base(r.URL.Path)
	}
	switch action {
	case "schedule":
		configTaskID := strings.SplitN(taskID, "@", 2)[0]
		current, ok := a.schedulerTaskSettings(configTaskID)
		if !ok {
			err = errors.New("scheduled task is not available")
			break
		}
		current.Schedule = r.FormValue("schedule")
		err = a.updateSchedulerTask(configTaskID, &current, current.Enabled)
	case "run":
		err = a.runSchedulerTaskNow(strings.SplitN(taskID, "@", 2)[0])
	case "enable":
		err = a.updateSchedulerTask(strings.SplitN(taskID, "@", 2)[0], nil, true)
	case "disable":
		err = a.updateSchedulerTask(strings.SplitN(taskID, "@", 2)[0], nil, false)
	default:
		err = errors.New("choose a scheduler action")
	}
	if err != nil {
		query := "?error=" + url.QueryEscape(err.Error())
		http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/scheduler/"+url.PathEscape(taskID)+query, http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/scheduler/"+url.PathEscape(taskID)+"?status=Task+action+accepted", http.StatusSeeOther)
}

func (a *App) schedulerPageData(w http.ResponseWriter, r *http.Request, username string, session store.Session, tasks []store.SchedulerTask, selected string) schedulerPageData {
	data := schedulerPageData{
		Username: username, AdminPath: a.configSnapshot().Server.AdminPath,
		Theme: a.adminPreferenceTheme(r), NextTheme: nextPreferenceTheme(a.adminPreferenceTheme(r)),
		Lang: requestLanguage(r), Dir: i18n.Direction(requestLanguage(r)),
		ThemeIcon: themeIcon(a.adminPreferenceTheme(r)), GuestCSRF: ensurePreferenceCSRF(w, r, a),
		SelectedTask: selected, StatusMessage: r.URL.Query().Get("status"), ErrorMessage: r.URL.Query().Get("error"),
	}
	data.CSRF = a.adminCSRFCookie(w, r, session)
	for _, task := range tasks {
		lastRun, nextRun := "—", "—"
		if task.LastRun > 0 {
			lastRun = time.Unix(task.LastRun, 0).UTC().Format("2006-01-02 15:04:05 UTC")
		}
		if task.NextRun > 0 {
			nextRun = time.Unix(task.NextRun, 0).UTC().Format("2006-01-02 15:04:05 UTC")
		}
		data.Tasks = append(data.Tasks, schedulerPageTask{
			ID: task.ID, Label: schedulerTaskLabel(strings.SplitN(task.ID, "@", 2)[0]), Type: task.TaskType,
			Schedule: task.Schedule, Enabled: task.Enabled, Status: task.LastStatus,
			LastRun: lastRun, NextRun: nextRun, RunCount: task.RunCount, FailCount: task.FailCount,
			CanDisable: schedulerTaskCanDisable(strings.SplitN(task.ID, "@", 2)[0]),
		})
	}
	sort.Slice(data.Tasks, func(i, j int) bool { return data.Tasks[i].ID < data.Tasks[j].ID })
	return data
}

func schedulerTaskCanDisable(taskID string) bool {
	switch taskID {
	case "geoip_update", "blocklist_update", "cve_update", "update_check", "public_ip_refresh", "backup_daily", "backup_hourly":
		return true
	default:
		return false
	}
}

func schedulerTaskLabel(id string) string {
	labels := map[string]string{
		"custom_domain_verification": "Custom Domain Verification",
		"custom_domain_ssl_renewal":  "Custom Domain SSL Renewal",
		"custom_domain_cleanup":      "Custom Domain Cleanup",
		"ssl_renewal":                "SSL Renewal",
		"geoip_update":               "GeoIP Update",
		"blocklist_update":           "Blocklist Update",
		"security_cleanup":           "Security Cleanup",
		"ip_block_cleanup":           "IP Block Cleanup",
		"public_ip_refresh":          "Public IP Refresh",
		"keyserver_retry":            "Keyserver Retry",
		"peer_feed_retry":            "Peer Feed Retry",
		"webhook_delivery":           "Webhook Delivery",
		"digest_delivery":            "Digest Delivery",
		"cve_update":                 "CVE Update",
		"update_check":               "Update Check",
		"session_cleanup":            "Session Cleanup",
		"token_cleanup":              "Token Cleanup",
		"article_expiry":             "Article Expiry",
		"log_rotation":               "Log Rotation",
		"backup_daily":               "Daily Backup",
		"backup_hourly":              "Hourly Backup",
		"healthcheck_self":           "Health Check",
		"tor_health":                 "Tor Health Check",
		"i2p_health":                 "I2P Health Check",
		"cluster_heartbeat":          "Cluster Heartbeat",
	}
	if label, ok := labels[id]; ok {
		return label
	}
	words := strings.Fields(strings.ReplaceAll(id, "_", " "))
	for index := range words {
		if len(words[index]) > 0 {
			words[index] = strings.ToUpper(words[index][:1]) + words[index][1:]
		}
	}
	return strings.Join(words, " ")
}

func (a *App) adminSchedulerAPI(w http.ResponseWriter, r *http.Request) {
	session, _, ok := a.currentAdmin(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Administrator authentication is required.")
		return
	}
	taskID := chi.URLParam(r, "id")
	if r.Method != http.MethodGet && !a.validSessionCSRF(r, session) {
		writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "Request verification failed.")
		return
	}
	switch r.Method {
	case http.MethodGet:
		a.readSchedulerAPI(w, r, taskID)
	case http.MethodPatch:
		var input struct {
			Schedule *string `json:"schedule"`
			Enabled  *bool   `json:"enabled"`
		}
		if err := decodeEmailAdminRequest(w, r, &input); err != nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "The scheduler settings document is invalid.")
			return
		}
		if input.Schedule == nil && input.Enabled == nil {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Provide a schedule or enabled value.")
			return
		}
		var schedule *string
		if input.Schedule != nil {
			schedule = input.Schedule
		}
		enabled := (*bool)(nil)
		if input.Enabled != nil {
			enabled = input.Enabled
		}
		current := a.schedulerTaskSettingsValue(taskID)
		if schedule != nil {
			current.Schedule = *schedule
		}
		if enabled != nil {
			current.Enabled = *enabled
		}
		if err := a.updateSchedulerTask(taskID, &current, current.Enabled); err != nil {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
			return
		}
		a.readSchedulerAPI(w, r, taskID)
	case http.MethodPost:
		switch {
		case strings.HasSuffix(r.URL.Path, "/run"):
			if err := a.runSchedulerTaskNow(taskID); err != nil {
				writeAPIError(w, http.StatusConflict, "TASK_UNAVAILABLE", err.Error())
				return
			}
			writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "data": map[string]string{"task_id": taskID, "status": "accepted"}})
		case strings.HasSuffix(r.URL.Path, "/enable"), strings.HasSuffix(r.URL.Path, "/disable"):
			enabled := strings.HasSuffix(r.URL.Path, "/enable")
			if err := a.updateSchedulerTask(taskID, nil, enabled); err != nil {
				writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
				return
			}
			a.readSchedulerAPI(w, r, taskID)
		default:
			writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use GET, PATCH, or a scheduler task action.")
		}
	default:
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use GET, PATCH, or POST.")
	}
}

func (a *App) readSchedulerAPI(w http.ResponseWriter, r *http.Request, taskID string) {
	tasks, err := a.Store.SchedulerTasks(r.Context())
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if taskID == "" {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": tasks})
		return
	}
	for _, task := range tasks {
		if task.ID != taskID {
			continue
		}
		if strings.HasSuffix(r.URL.Path, "/history") {
			history, err := a.Store.SchedulerHistory(r.Context(), taskID)
			if err != nil {
				a.internalError(w, r, err)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": history})
			return
		}
		history, err := a.Store.SchedulerHistory(r.Context(), taskID)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"task": task, "history": history}})
		return
	}
	writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Scheduled task was not found.")
}

func (a *App) runSchedulerTaskNow(taskID string) error {
	taskID = strings.SplitN(taskID, "@", 2)[0]
	a.schedulerMu.RLock()
	task, exists := a.schedulerTasks[taskID]
	nodeID, ctx, stopping := a.schedulerNodeID, a.schedulerCtx, a.schedulerStopping
	a.schedulerMu.RUnlock()
	if !exists || nodeID == "" || ctx == nil || ctx.Err() != nil || stopping {
		return errors.New("scheduler task is not currently available")
	}
	settings, ok := a.schedulerTaskSettings(taskID)
	if !ok || !settings.Enabled {
		return errors.New("disabled scheduler tasks cannot be run manually")
	}
	if !a.queueSchedulerTask(nodeID, task, settings) {
		return errors.New("scheduler is shutting down")
	}
	return nil
}

func (a *App) updateSchedulerTask(taskID string, update *config.SchedulerTaskConfig, enabled bool) error {
	taskID = strings.SplitN(taskID, "@", 2)[0]
	if update == nil {
		current, ok := a.schedulerTaskSettings(taskID)
		if !ok {
			return errors.New("scheduled task is not available")
		}
		current.Enabled = enabled
		update = &current
	}
	a.schedulerMu.RLock()
	_, registered := a.schedulerTasks[taskID]
	a.schedulerMu.RUnlock()
	if !registered {
		return errors.New("scheduled task is not currently available")
	}
	if !update.Enabled && !schedulerTaskCanDisable(taskID) {
		return errors.New("this scheduled task is required and cannot be disabled")
	}
	if _, err := scheduler.ParseSchedule(strings.TrimSpace(update.Schedule)); err != nil {
		return errors.New("enter a valid cron schedule or supported interval")
	}
	update.Schedule = strings.TrimSpace(update.Schedule)
	if err := config.SaveSchedulerTaskSettings(a.SMTPConfigPath, taskID, *update); err != nil {
		return errors.New("scheduler settings could not be saved")
	}
	a.schedulerConfigMu.Lock()
	a.updateConfig(func(cfg *appConfig) {
		tasks := make(map[string]config.SchedulerTaskConfig, len(cfg.Scheduler.Tasks)+1)
		for id, task := range cfg.Scheduler.Tasks {
			tasks[id] = task
		}
		tasks[taskID] = *update
		cfg.Scheduler.Tasks = tasks
	})
	a.schedulerConfigMu.Unlock()
	a.schedulerMu.RLock()
	task := a.schedulerTasks[taskID]
	a.schedulerMu.RUnlock()
	a.schedulerMu.RLock()
	nodeID := a.schedulerNodeID
	a.schedulerMu.RUnlock()
	return a.Store.SaveSchedulerTask(context.Background(), store.SchedulerTask{ID: schedulerStateID(task, nodeID), Name: task.name, TaskType: task.typeID, Enabled: update.Enabled, Schedule: update.Schedule})
}

var schedulerPageTemplate = template.Must(template.New("scheduler-admin-page").Parse(`<!doctype html>
<html lang="{{.Lang}}" dir="{{.Dir}}" class="theme-{{.Theme}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Scheduler · usenexus</title><link rel="stylesheet" href="/static/css/common.css"><link rel="stylesheet" href="/static/css/components.css"><link rel="stylesheet" href="/static/css/admin.css"></head><body><a class="skip-link" href="#main-content">Skip to main content</a><a class="skip-link" href="#admin-navigation">Skip to navigation</a><input type="checkbox" id="nav-toggle" class="nav-checkbox" aria-label="Toggle administration navigation"><header class="topbar"><label for="nav-toggle" class="nav-toggle" aria-label="Toggle administration navigation">☰</label><a href="/server/{{.AdminPath}}" class="site-brand">usenexus</a><span class="status status-ok" aria-label="Signed in as {{.Username}}">{{.Username}}</span><form method="post" action="/server/auth/logout"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><button class="btn btn-secondary" type="submit">Sign out</button></form></header><div class="grid"><nav id="admin-navigation" class="sidebar" aria-label="Administration"><label for="nav-toggle" class="nav-toggle" aria-label="Close administration navigation">Close</label><a class="dropdown-item" href="/server/{{.AdminPath}}">Dashboard</a><strong>Server</strong><a class="dropdown-item" href="/server/{{.AdminPath}}/groups">Groups</a><a class="dropdown-item" href="/server/{{.AdminPath}}/users">Users</a><a class="dropdown-item" href="/server/{{.AdminPath}}/domains">Domains</a><a class="dropdown-item" href="/server/{{.AdminPath}}/scheduler">Scheduler</a><a class="dropdown-item" href="/server/{{.AdminPath}}/email">Email</a><a class="dropdown-item" href="/server/{{.AdminPath}}/backup">Backup</a><a class="dropdown-item" href="/server/{{.AdminPath}}/info">Information</a><strong>Security</strong><a class="dropdown-item" href="/server/{{.AdminPath}}/security/ratelimit">Rate limits</a><a class="dropdown-item" href="/server/{{.AdminPath}}/network/geoip">GeoIP</a><a class="dropdown-item" href="/server/{{.AdminPath}}/logs/audit">Audit log</a><a class="dropdown-item" href="/server/{{.AdminPath}}/peers">NNTP peers</a><a class="dropdown-item" href="/server/{{.AdminPath}}/peer-controls">Peer control review</a></nav><main id="main-content" class="site-main"><div class="container container-lg"><header class="page-header"><h1 class="page-title">Scheduler</h1></header><p>Scheduled work runs inside this server and its run history is kept for each task.</p><p>Signed in as {{.Username}}</p>{{if .StatusMessage}}<p role="status">{{.StatusMessage}}</p>{{end}}{{if .ErrorMessage}}<p role="alert" class="error">{{.ErrorMessage}}</p>{{end}}
<section class="section-card" aria-labelledby="scheduler-tasks-heading"><h2 id="scheduler-tasks-heading">Scheduled tasks</h2><div class="table-wrapper"><table class="data-table"><thead><tr><th scope="col">Task</th><th scope="col">Enabled</th><th scope="col">Type</th><th scope="col">Schedule</th><th scope="col">Status</th><th scope="col">Last run</th><th scope="col">Next run</th><th scope="col">Counts</th><th scope="col">Actions</th></tr></thead><tbody>{{range .Tasks}}<tr><th scope="row"><a href="/server/{{$.AdminPath}}/scheduler/{{.ID}}">{{.Label}}</a></th><td>{{.Enabled}}</td><td>{{.Type}}</td><td><code>{{.Schedule}}</code></td><td>{{.Status}}</td><td>{{.LastRun}}</td><td>{{.NextRun}}</td><td>{{.RunCount}} successful · {{.FailCount}} failed</td><td><form method="post" action="/server/{{$.AdminPath}}/scheduler/{{.ID}}/run"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><button class="btn btn-secondary btn-sm" {{if not .Enabled}}disabled{{end}}>Run now</button></form>{{if .CanDisable}}<form method="post" action="/server/{{$.AdminPath}}/scheduler/{{.ID}}/{{if .Enabled}}disable{{else}}enable{{end}}"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><button class="btn btn-ghost btn-sm">{{if .Enabled}}Disable{{else}}Enable{{end}}</button></form>{{end}}</td></tr>{{end}}</tbody></table></div></section>
{{if .SelectedTask}}<section class="section-card" aria-labelledby="scheduler-task-config-heading"><h2 id="scheduler-task-config-heading">Task configuration: {{.SelectedTask}}</h2><dl><dt>Type</dt><dd>{{.SelectedType}}</dd><dt>Enabled</dt><dd>{{.SelectedEnabled}}</dd></dl><form class="stack" method="post" action="/server/{{.AdminPath}}/scheduler/{{.SelectedTask}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="action" value="schedule"><div class="form-group"><label class="form-group-label" for="schedule">Schedule</label><input class="input" id="schedule" name="schedule" value="{{.SelectedSchedule}}" required maxlength="128"></div><button class="btn btn-primary" type="submit">Save schedule</button></form></section><section class="section-card" aria-labelledby="scheduler-history-heading"><h2 id="scheduler-history-heading">Recent history: {{.SelectedTask}}</h2>{{if .History}}<ol>{{range .History}}<li>{{.Status}} · {{.StartedAt}} · {{.DurationMS}} ms{{if .Error}} · {{.Error}}{{end}}</li>{{end}}</ol>{{else}}<p>No executions have been recorded.</p>{{end}}</section>{{end}}</div></main></div><footer class="admin-footer"><div class="admin-footer-content"><span><a href="/server/{{.AdminPath}}/info">usenexus server information</a></span><span class="admin-footer-separator">·</span><span>Server administration</span></div></footer></body></html>`))

var _ = scheduler.ParseSchedule
