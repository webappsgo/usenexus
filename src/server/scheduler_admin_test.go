package server

import (
	"context"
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

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestSchedulerAdminPagesAndAPI(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "scheduler.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	admin := store.Admin{Username: "scheduler-admin", Email: "scheduler@example.test", PasswordHash: "hash"}
	if err := database.CreateAdmin(ctx, admin); err != nil {
		t.Fatal(err)
	}
	admin, err = database.AdminByUsername(ctx, admin.Username)
	if err != nil {
		t.Fatal(err)
	}
	const sessionToken, csrfToken = "scheduler-session", "scheduler-csrf"
	if err := database.CreateSession(ctx, store.Session{TokenHash: service.HashToken(sessionToken), AdminID: admin.ID, CSRFHash: service.HashToken(csrfToken), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := database.SaveSchedulerTask(ctx, store.SchedulerTask{ID: "geoip_update", Name: "Update GeoIP", TaskType: "local", Enabled: true, Schedule: "@every 24h"}); err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))

	request := negotiatedTestRequest(http.MethodGet, "/server/administration/scheduler", nil)
	request.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
	request.AddCookie(&http.Cookie{Name: "usenexus_csrf", Value: csrfToken})
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "GeoIP Update") || !strings.Contains(response.Body.String(), "Scheduled tasks") || !strings.Contains(response.Body.String(), `name="csrf_token" value="scheduler-csrf"`) {
		t.Fatalf("scheduler page returned %d: %s", response.Code, response.Body.String())
	}
	for _, markup := range []string{
		`class="btn btn-secondary btn-sm"`,
		`class="btn btn-ghost btn-sm"`,
	} {
		if !strings.Contains(response.Body.String(), markup) {
			t.Errorf("scheduler page is missing shared control markup %q", markup)
		}
	}

	request = negotiatedTestRequest(http.MethodGet, "/server/administration/scheduler/geoip_update", nil)
	request.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
	request.AddCookie(&http.Cookie{Name: "usenexus_csrf", Value: csrfToken})
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Recent history: geoip_update") || !strings.Contains(response.Body.String(), `name="schedule"`) || !strings.Contains(response.Body.String(), `name="action" value="schedule"`) {
		t.Fatalf("scheduler history page returned %d: %s", response.Code, response.Body.String())
	}
	if !strings.Contains(response.Body.String(), `class="input" id="schedule"`) || !strings.Contains(response.Body.String(), `class="btn btn-primary" type="submit">Save schedule</button>`) {
		t.Fatal("scheduler history form is missing shared input and button markup")
	}

	request = negotiatedTestRequest(http.MethodGet, "/api/v1/server/administration/scheduler", nil)
	request.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"geoip_update"`) {
		t.Fatalf("scheduler list API returned %d: %s", response.Code, response.Body.String())
	}

	request = negotiatedTestRequest(http.MethodGet, "/api/v1/server/administration/scheduler/geoip_update/history", nil)
	request.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"data":[]`) {
		t.Fatalf("scheduler history API returned %d: %s", response.Code, response.Body.String())
	}

	request = negotiatedTestRequest(http.MethodGet, "/api/v1/server/administration/scheduler/missing", nil)
	request.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("missing scheduler task API returned %d: %s", response.Code, response.Body.String())
	}

	request = negotiatedTestRequest(http.MethodGet, "/api/v1/server/swagger", nil)
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "/server/administration/scheduler/{id}/history") {
		t.Fatalf("OpenAPI document does not describe scheduler history: %d: %s", response.Code, response.Body.String())
	}

	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  scheduler: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	app.SetSMTPConfigPath(configPath)
	app.schedulerTasks = map[string]scheduledTask{"geoip_update": {name: "geoip_update", typeID: "global"}}
	patchRequest := negotiatedTestRequest(http.MethodPatch, "/api/v1/server/administration/scheduler/geoip_update", strings.NewReader(`{"schedule":"@every 30m"}`))
	patchRequest.Header.Set("Content-Type", "application/json")
	patchRequest.Header.Set("X-CSRF-Token", csrfToken)
	patchRequest.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
	patchRequest.AddCookie(&http.Cookie{Name: "usenexus_csrf", Value: csrfToken})
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, patchRequest)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"schedule":"@every 30m"`) {
		t.Fatalf("scheduler update API returned %d: %s", response.Code, response.Body.String())
	}
	updatedTasks, err := database.SchedulerTasks(ctx)
	if err != nil || len(updatedTasks) != 1 || updatedTasks[0].Schedule != "@every 30m" {
		t.Fatalf("persisted scheduler update = %+v, error = %v", updatedTasks, err)
	}
	form := url.Values{"csrf_token": {csrfToken}, "action": {"schedule"}, "schedule": {"@every 45m"}}
	pageUpdate := negotiatedTestRequest(http.MethodPost, "/server/administration/scheduler/geoip_update", strings.NewReader(form.Encode()))
	pageUpdate.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	pageUpdate.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
	pageUpdate.AddCookie(&http.Cookie{Name: "usenexus_csrf", Value: csrfToken})
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, pageUpdate)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("scheduler page update returned %d: %s", response.Code, response.Body.String())
	}
	updatedTasks, err = database.SchedulerTasks(ctx)
	if err != nil || len(updatedTasks) != 1 || updatedTasks[0].Schedule != "@every 45m" {
		t.Fatalf("persisted scheduler page update = %+v, error = %v", updatedTasks, err)
	}
}

func TestSchedulerTaskLabelAndSettingsValidation(t *testing.T) {
	if got := schedulerTaskLabel("geoip_update"); got != "GeoIP Update" {
		t.Fatalf("scheduler task label = %q", got)
	}
	if !schedulerTaskCanDisable("backup_daily") || !schedulerTaskCanDisable("public_ip_refresh") || schedulerTaskCanDisable("session_cleanup") || schedulerTaskCanDisable("database_check") {
		t.Fatal("scheduler disable policy does not match optional and required task classes")
	}
	app := &App{Config: config.Default()}
	if err := app.updateSchedulerTask("unknown", nil, true); err == nil {
		t.Fatal("unknown scheduler task was accepted")
	}
	app.schedulerTasks = map[string]scheduledTask{"session_cleanup": {name: "Session cleanup", typeID: "local"}}
	if err := app.updateSchedulerTask("session_cleanup", nil, false); err == nil {
		t.Fatal("required scheduler task was disabled")
	}
}

func TestSchedulerShutdownWaitsForRunningTask(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "scheduler.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := database.SaveSchedulerTask(ctx, store.SchedulerTask{ID: "drain_test@node-drain", Name: "Drain test", TaskType: "local", Enabled: true, Schedule: "@every 1h"}); err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	taskCtx, cancel := context.WithCancel(context.Background())
	started, release := make(chan struct{}), make(chan struct{})
	app.schedulerCtx, app.schedulerCancel, app.schedulerNodeID = taskCtx, cancel, "node-drain"
	app.schedulerTasks = map[string]scheduledTask{"drain_test": {name: "drain_test", typeID: "local", run: func(context.Context) error {
		close(started)
		<-release
		return nil
	}}}
	if !app.queueSchedulerTask("node-drain", app.schedulerTasks["drain_test"], config.SchedulerTaskConfig{Enabled: true}) {
		t.Fatal("running task was not accepted")
	}
	<-started
	stopped := make(chan struct{})
	go func() {
		app.stopSchedulerTasks()
		close(stopped)
	}()
	time.Sleep(20 * time.Millisecond)
	select {
	case <-stopped:
		t.Fatal("scheduler shutdown returned before the running task finished")
	default:
	}
	close(release)
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("scheduler shutdown did not finish after the task completed")
	}
	if app.queueSchedulerTask("node-drain", app.schedulerTasks["drain_test"], config.SchedulerTaskConfig{Enabled: true}) {
		t.Fatal("scheduler accepted work after shutdown began")
	}
	history, err := database.SchedulerHistory(ctx, "drain_test@node-drain")
	if err != nil || len(history) != 1 || history[0].Status != "success" {
		t.Fatalf("drained task history = %+v, err %v", history, err)
	}
}
