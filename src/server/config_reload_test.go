package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/config"
	"gopkg.in/yaml.v3"
)

func TestChangedConfigSettingsUsesCanonicalOverlaySections(t *testing.T) {
	current := config.Default()
	candidate := current
	candidate.Server.Tor.UseNetwork = !current.Server.Tor.UseNetwork
	candidate.Server.I2P.Enabled = !current.Server.I2P.Enabled
	changed := changedConfigSettings(current, candidate)
	for _, expected := range []string{"tor.use_network", "i2p.enabled"} {
		found := false
		for _, setting := range changed {
			if setting == expected {
				found = true
			}
		}
		if !found {
			t.Errorf("changed settings %v do not include canonical path %q", changed, expected)
		}
	}
}

func TestSMTPListenerSettingsRequireRestart(t *testing.T) {
	for _, setting := range []string{
		"smtp_in.enabled", "smtp_in.address", "smtp_in.port", "smtp_in.require_starttls", "smtp_in.auth_enabled", "smtp_in.max_connections",
		"smtp_submission.enabled", "smtp_submission.address", "smtp_submission.port",
		"smtps.enabled", "smtps.address", "smtps.port",
	} {
		if !requiresConfigRestart(setting) {
			t.Errorf("listener setting %q does not require a restart", setting)
		}
	}
	if requiresConfigRestart("server.branding.title") {
		t.Fatal("live branding setting unexpectedly requires a restart")
	}
}

func TestConfigReloadKeepsSMTPListenerSettingsUntilRestart(t *testing.T) {
	initial := normalizedReloadTestConfig(t)
	app := New(initial, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", nil)
	path := filepath.Join(t.TempDir(), "server.yml")
	candidate := initial
	candidate.SMTPIn.Port++
	candidate.SMTPSubmission.Port++
	candidate.SMTPS.Port++
	writeReloadConfig(t, path, candidate)
	result, err := app.reloadConfiguration(context.Background(), path)
	if err != nil {
		t.Fatalf("reload listener config: %v", err)
	}
	if !result.PendingRestart || len(result.RestartReason) != 3 {
		t.Fatalf("listener reload result = %+v, want three restart reasons", result)
	}
	active := app.configSnapshot()
	if active.SMTPIn.Port != initial.SMTPIn.Port || active.SMTPSubmission.Port != initial.SMTPSubmission.Port || active.SMTPS.Port != initial.SMTPS.Port {
		t.Fatalf("active SMTP ports changed before restart: %d/%d/%d", active.SMTPIn.Port, active.SMTPSubmission.Port, active.SMTPS.Port)
	}
}

func TestConfigReloadAppliesLiveSettingsAndTracksRestartChanges(t *testing.T) {
	initial := normalizedReloadTestConfig(t)
	app := New(initial, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", nil)
	path := filepath.Join(t.TempDir(), "server.yml")
	candidate := initial
	candidate.Server.Branding.Title = "Reloaded title"
	candidate.Server.Port++
	writeReloadConfig(t, path, candidate)

	result, err := app.reloadConfiguration(context.Background(), path)
	if err != nil {
		t.Fatalf("reload valid configuration: %v", err)
	}
	if result.Status != "restart_required" || !result.PendingRestart {
		t.Fatalf("reload result = %+v, want restart_required", result)
	}
	if len(result.RestartReason) != 1 || result.RestartReason[0] != "server.port" {
		t.Fatalf("restart reasons = %v, want [server.port]", result.RestartReason)
	}
	active := app.configSnapshot()
	if active.Server.Branding.Title != "Reloaded title" {
		t.Fatalf("live branding title = %q, want Reloaded title", active.Server.Branding.Title)
	}
	if active.Server.Port != initial.Server.Port {
		t.Fatalf("active port = %d, want original %d until restart", active.Server.Port, initial.Server.Port)
	}

	candidate.Server.Port = initial.Server.Port
	writeReloadConfig(t, path, candidate)
	result, err = app.reloadConfiguration(context.Background(), path)
	if err != nil {
		t.Fatalf("reload configuration after reverting restart-only setting: %v", err)
	}
	if result.Status != "reloaded" || result.PendingRestart || len(result.RestartReason) != 0 {
		t.Fatalf("reverted reload result = %+v, want no pending restart", result)
	}
}

func TestConfigReloadRejectsInvalidConfigurationWithoutChangingRuntime(t *testing.T) {
	initial := normalizedReloadTestConfig(t)
	app := New(initial, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", nil)
	path := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(path, []byte("server: ["), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := app.reloadConfiguration(context.Background(), path); err == nil {
		t.Fatal("invalid configuration was accepted")
	}
	if got := app.configSnapshot().Server.Branding.Title; got != initial.Server.Branding.Title {
		t.Fatalf("runtime branding changed after rejected reload: %q", got)
	}
}

func TestConfigReloadAPIRequiresAdminAndRejectsBodies(t *testing.T) {
	initial := normalizedReloadTestConfig(t)
	app := New(initial, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", nil)
	app.ConfigPath = filepath.Join(t.TempDir(), "server.yml")
	writeReloadConfig(t, app.ConfigPath, initial)
	app.setOperatorToken("adm_config-reload-test-token")

	unauthorized := httptest.NewRecorder()
	app.configReloadAPI(unauthorized, httptest.NewRequest(http.MethodPost, "/api/v1/server/config/reload", nil))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status = %d, want %d", unauthorized.Code, http.StatusUnauthorized)
	}

	bodyRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/config/reload", strings.NewReader("{}"))
	bodyRequest.Header.Set("Authorization", "Bearer adm_config-reload-test-token")
	bodyResponse := httptest.NewRecorder()
	app.configReloadAPI(bodyResponse, bodyRequest)
	if bodyResponse.Code != http.StatusBadRequest {
		t.Fatalf("body request status = %d, want %d", bodyResponse.Code, http.StatusBadRequest)
	}

	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/config/reload", nil)
	request.Header.Set("Authorization", "Bearer adm_config-reload-test-token")
	response := httptest.NewRecorder()
	app.configReloadAPI(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("reload API status = %d, body %s", response.Code, response.Body.String())
	}
	var result configReloadResult
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatalf("decode reload response: %v", err)
	}
	if result.Status != "reloaded" || result.PendingRestart {
		t.Fatalf("reload API response = %+v, want successful reload", result)
	}
}

func TestConfigSnapshotAndUpdatesAreSafeForConcurrentReaders(t *testing.T) {
	app := &App{Config: config.Default()}
	const iterations = 100
	var group sync.WaitGroup
	for reader := 0; reader < 4; reader++ {
		group.Add(1)
		go func() {
			defer group.Done()
			for index := 0; index < iterations; index++ {
				settings := app.configSnapshot()
				_ = settings.Server.Branding.Title
				for range settings.Scheduler.Tasks {
					break
				}
			}
		}()
	}
	group.Add(1)
	go func() {
		defer group.Done()
		for index := 0; index < iterations; index++ {
			app.updateConfig(func(settings *appConfig) {
				settings.Server.Branding.Title = strings.Repeat("x", index%8+1)
				tasks := make(map[string]config.SchedulerTaskConfig, len(settings.Scheduler.Tasks)+1)
				for id, task := range settings.Scheduler.Tasks {
					tasks[id] = task
				}
				settings.Scheduler.Tasks = tasks
			})
		}
	}()
	group.Wait()
}

func TestConfigSnapshotDeepCopiesMutableValues(t *testing.T) {
	app := &App{Config: config.Default()}
	app.updateConfig(func(cfg *appConfig) {
		cfg.Scheduler.Tasks["snapshot_test"] = config.SchedulerTaskConfig{Enabled: true}
		cfg.Server.Metrics.DurationBuckets = []float64{1, 2}
		cfg.Server.Metrics.Auth.Tokens = map[string]string{"test": "initial"}
	})
	snapshot := app.configSnapshot()
	snapshot.Scheduler.Tasks["snapshot_test"] = config.SchedulerTaskConfig{Enabled: false}
	snapshot.Server.Metrics.DurationBuckets[0] = 99
	snapshot.Server.Metrics.Auth.Tokens["test"] = "changed"
	current := app.configSnapshot()
	if !current.Scheduler.Tasks["snapshot_test"].Enabled || current.Server.Metrics.DurationBuckets[0] != 1 || current.Server.Metrics.Auth.Tokens["test"] != "initial" {
		t.Fatalf("snapshot mutation changed live configuration: %+v", current.Server)
	}
}

func TestSchedulerConfigChangeNotificationIsNonblocking(t *testing.T) {
	changed := make(chan struct{}, 1)
	app := &App{schedulerChanged: changed}
	app.notifySchedulerConfigChanged()
	app.notifySchedulerConfigChanged()
	if len(changed) != 1 {
		t.Fatalf("scheduler change notifications queued = %d, want a coalesced signal", len(changed))
	}
}

func TestConfigGenerationWaitsForInFlightRequestsButAllowsReloadRequest(t *testing.T) {
	app := &App{}
	entered := make(chan struct{}, 2)
	handler := app.configGenerationHandler(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { entered <- struct{}{} }))
	app.configGenerationMu.Lock()
	reloadDone := make(chan struct{})
	go func() {
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/api/v1/server/config/reload", nil))
		close(reloadDone)
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		app.configGenerationMu.Unlock()
		t.Fatal("reload request was blocked by the generation swap")
	}
	select {
	case <-reloadDone:
	case <-time.After(time.Second):
		app.configGenerationMu.Unlock()
		t.Fatal("configuration reload endpoint did not bypass the request generation lock")
	}
	requestDone := make(chan struct{})
	go func() {
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
		close(requestDone)
	}()
	select {
	case <-entered:
		t.Fatal("ordinary request entered while a configuration generation was being swapped")
	case <-time.After(100 * time.Millisecond):
	}
	app.configGenerationMu.Unlock()
	select {
	case <-requestDone:
	case <-time.After(time.Second):
		t.Fatal("ordinary request did not resume after config publication")
	}
}

func TestSetupConfigurationRequestsBypassGenerationLock(t *testing.T) {
	app := &App{}
	entered := make(chan struct{}, 1)
	handler := app.configGenerationHandler(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { entered <- struct{}{} }))
	for _, path := range []string{"/server/custom-admin/setup", "/api/v1/server/custom-admin/setup/config", "/api/v1/server/custom-admin/setup/services"} {
		app.configGenerationMu.Lock()
		done := make(chan struct{})
		go func(requestPath string) {
			handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, requestPath, nil))
			close(done)
		}(path)
		select {
		case <-entered:
		case <-time.After(time.Second):
			app.configGenerationMu.Unlock()
			t.Fatalf("setup configuration request %s was blocked by the generation swap", path)
		}
		select {
		case <-done:
		case <-time.After(time.Second):
			app.configGenerationMu.Unlock()
			t.Fatalf("setup configuration request %s did not complete during the generation swap", path)
		}
		app.configGenerationMu.Unlock()
	}
}

func TestRestartSettingClassificationMatchesSpecification(t *testing.T) {
	for _, setting := range []string{"server.port", "server.address", "server.https_port", "server.ssl.enabled", "server.ssl.cert", "server.daemonize", "server.pidfile", "database.driver", "database.url"} {
		if !requiresConfigRestart(setting) {
			t.Errorf("%q must require restart", setting)
		}
	}
	for _, setting := range []string{"server.ssl.letsencrypt.enabled", "server.branding.title", "server.notifications.email.smtp.host", "web.cors"} {
		if requiresConfigRestart(setting) {
			t.Errorf("%q must be live reloadable", setting)
		}
	}
}

func writeReloadConfig(t *testing.T, path string, cfg config.Config) {
	t.Helper()
	data, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal reload config: %v", err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatalf("write reload config: %v", err)
	}
}

func normalizedReloadTestConfig(t *testing.T) config.Config {
	t.Helper()
	path := filepath.Join(t.TempDir(), "server.yml")
	writeReloadConfig(t, path, config.Default())
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("load default reload test configuration: %v", err)
	}
	return cfg
}
