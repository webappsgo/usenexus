package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/backup"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/scheduler"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
	"golang.org/x/crypto/acme/autocert"
)

func maintenanceTestApp(t *testing.T) (*App, *store.Store) {
	t.Helper()
	dir, err := backup.NewProjectTempDir("webappsgo", "usenexus")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	database, err := store.Open(context.Background(), "sqlite", "", filepath.Join(dir, "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	return app, database
}

func TestScheduledContextServices(t *testing.T) {
	ctx := context.Background()
	if scheduledUpdateCheck(ctx) != nil || scheduledBackup(ctx) != nil {
		t.Fatal("scheduled services unexpectedly exist in a background context")
	}
	update := func(context.Context) error { return nil }
	ctx = WithScheduledUpdateCheck(ctx, update)
	if got := scheduledUpdateCheck(ctx); got == nil {
		t.Fatal("scheduled update service was not retained in context")
	}
	backupRun := func(context.Context, string) error { return nil }
	ctx = WithScheduledBackup(ctx, backupRun)
	if got := scheduledBackup(ctx); got == nil {
		t.Fatal("scheduled backup service was not retained in context")
	}
}

func TestRefreshScheduledTasksAppliesEnableAndScheduleChanges(t *testing.T) {
	app, database := maintenanceTestApp(t)
	ctx := context.Background()
	for _, task := range []store.SchedulerTask{
		{ID: "enabled", Enabled: true, Schedule: "@every 1m"},
		{ID: "disabled", Enabled: false, Schedule: "@every 2m"},
		{ID: "invalid", Enabled: true, Schedule: "not a schedule"},
		{ID: "unregistered", Enabled: true, Schedule: "@every 1m"},
	} {
		if err := database.SaveSchedulerTask(ctx, task); err != nil {
			t.Fatal(err)
		}
	}
	tasks := map[string]scheduledTask{
		"enabled": {name: "enabled"}, "disabled": {name: "disabled"}, "invalid": {name: "invalid"},
	}
	next := map[string]time.Time{"disabled": time.Now().Add(time.Hour), "invalid": time.Now().Add(time.Hour)}
	known := map[string]string{"enabled": "@every 1m", "invalid": "stale"}
	app.refreshScheduledTasks(ctx, time.UTC, tasks, next, known)
	if _, exists := next["disabled"]; exists {
		t.Fatal("disabled task retained a next run")
	}
	if _, exists := next["invalid"]; exists {
		t.Fatal("invalid schedule retained a next run")
	}
	if _, exists := next["enabled"]; !exists || known["enabled"] != "@every 1m" {
		t.Fatal("unchanged enabled task was not preserved")
	}
	if _, exists := known["unregistered"]; exists {
		t.Fatal("unregistered task entered scheduler state")
	}
	parsed, err := scheduler.ParseSchedule("@every 3m")
	if err != nil {
		t.Fatal(err)
	}
	changed := time.Now().In(time.UTC)
	if err := database.SaveSchedulerTask(ctx, store.SchedulerTask{ID: "enabled", Enabled: true, Schedule: "@every 3m"}); err != nil {
		t.Fatal(err)
	}
	app.refreshScheduledTasks(ctx, time.UTC, tasks, next, known)
	if !next["enabled"].After(changed) || next["enabled"].After(parsed.Next(changed).Add(time.Second)) {
		t.Fatalf("changed schedule did not refresh next run: %v", next["enabled"])
	}
}

func TestScheduledTaskAttemptRecordsSuccessFailureAndPanic(t *testing.T) {
	app, database := maintenanceTestApp(t)
	ctx := context.Background()
	for _, test := range []struct {
		name string
		run  func(context.Context) error
		want string
	}{
		{name: "success", run: func(context.Context) error { return nil }, want: "success"},
		{name: "failure", run: func(context.Context) error { return errors.New("expected failure") }, want: "failed"},
		{name: "panic", run: func(context.Context) error { panic("expected panic") }, want: "failed"},
	} {
		if err := database.SaveSchedulerTask(ctx, store.SchedulerTask{ID: test.name, Name: test.name, TaskType: "local", Enabled: true, Schedule: "@every 1m"}); err != nil {
			t.Fatal(err)
		}
		err := app.runScheduledTaskAttempt(ctx, "node-test", scheduledTask{name: test.name, run: test.run})
		if test.want == "success" && err != nil {
			t.Fatalf("successful task returned error: %v", err)
		}
		if test.want == "failed" && err == nil {
			t.Fatalf("%s task did not report failure", test.name)
		}
		rows, listErr := app.Store.SchedulerHistory(ctx, test.name)
		if listErr != nil || len(rows) != 1 || rows[0].Status != test.want {
			t.Fatalf("%s run history = %+v, %v", test.name, rows, listErr)
		}
	}
}

func TestRunScheduledTaskStopsRetryWhenContextIsCanceled(t *testing.T) {
	app, database := maintenanceTestApp(t)
	ctx, cancel := context.WithCancel(context.Background())
	if err := database.SaveSchedulerTask(context.Background(), store.SchedulerTask{ID: "retry", Name: "retry", TaskType: "local", Enabled: true, Schedule: "@every 1m"}); err != nil {
		t.Fatal(err)
	}
	calls := 0
	app.runScheduledTask(ctx, "node-test", scheduledTask{name: "retry", run: func(context.Context) error {
		calls++
		cancel()
		return errors.New("retry")
	}}, config.SchedulerTaskConfig{RetryOnFail: true, RetryDelay: "1m"})
	if calls != 1 {
		t.Fatalf("task ran %d times after retry context was canceled", calls)
	}
}

func TestRunSchedulerStoresDisabledTasksAndStopsOnCanceledContext(t *testing.T) {
	app, _ := maintenanceTestApp(t)
	for name, settings := range app.Config.Server.Scheduler.Tasks {
		settings.Enabled = false
		app.Config.Server.Scheduler.Tasks[name] = settings
	}
	app.RunScheduler(context.Background())
	tasks, err := app.Store.SchedulerTasks(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(tasks) == 0 {
		t.Fatal("scheduler did not persist its configured tasks")
	}
	for _, task := range tasks {
		if task.Enabled {
			t.Errorf("task %q unexpectedly enabled", task.ID)
		}
	}
}

func TestMaintenanceCallbacksHandleEmptyStore(t *testing.T) {
	app, _ := maintenanceTestApp(t)
	ctx := context.Background()
	for name, run := range map[string]func(context.Context) error{
		"session cleanup": app.cleanupSessions,
		"token cleanup":   app.cleanupTokens,
		"self health":     app.checkSelfHealth,
		"domain retry":    app.retryCustomDomainVerification,
		"domain renewal":  app.renewCustomDomainCertificates,
		"domain cleanup":  app.cleanupCustomDomains,
	} {
		if err := run(ctx); err != nil {
			t.Errorf("%s on empty store: %v", name, err)
		}
	}
	if err := app.updateGeoIP(ctx); err == nil {
		t.Fatal("enabled GeoIP update succeeded without a service")
	}
}

func TestRefreshPublicIPsReturnsAfterCanceledInitialLookup(t *testing.T) {
	app, _ := maintenanceTestApp(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	app.RefreshPublicIPs(ctx)
	app.publicIPMu.RLock()
	checked := app.publicIPs.LastChecked
	app.publicIPMu.RUnlock()
	if checked.IsZero() {
		t.Fatal("initial public IP refresh did not publish a checked result")
	}
}

func TestEncryptedACMECacheRoundTripsAndDeletesEntries(t *testing.T) {
	app, _ := maintenanceTestApp(t)
	cache := encryptedACMECache{app: app}
	ctx := context.Background()
	key := "challenge+token"
	if _, err := cache.Get(ctx, key); !errors.Is(err, autocert.ErrCacheMiss) {
		t.Fatalf("missing ACME cache entry error = %v", err)
	}
	if err := cache.Put(ctx, key, []byte("issued-challenge")); err != nil {
		t.Fatal(err)
	}
	value, err := cache.Get(ctx, key)
	if err != nil || string(value) != "issued-challenge" {
		t.Fatalf("ACME cache value = %q, %v", value, err)
	}
	if err := cache.Delete(ctx, key); err != nil {
		t.Fatal(err)
	}
	if _, err := cache.Get(ctx, key); !errors.Is(err, autocert.ErrCacheMiss) {
		t.Fatalf("deleted ACME cache entry error = %v", err)
	}
	if app.DomainTLSConfig() == nil {
		t.Fatal("custom-domain TLS configuration is unavailable")
	}
}

func TestCustomDomainPagesRenderWithoutJavaScript(t *testing.T) {
	app, database := maintenanceTestApp(t)
	ctx := context.Background()
	if err := database.CreateUser(ctx, store.User{Username: "domain-pages", Email: "domains@example.test", PasswordHash: "hash", Verified: true}); err != nil {
		t.Fatal(err)
	}
	owner, err := database.UserByUsername(ctx, "domain-pages")
	if err != nil {
		t.Fatal(err)
	}
	const sessionToken, csrfToken = "domain-page-session", "domain-page-csrf-token"
	if err := database.CreateUserSession(ctx, store.UserSession{TokenHash: service.HashToken(sessionToken), CSRFHash: service.HashToken(csrfToken), UserID: owner.ID, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	domain, err := database.CreateCustomDomain(ctx, store.CustomDomain{OwnerType: "user", OwnerID: owner.ID, Domain: "blog.example.org", VerificationToken: "verify-token"}, "user", owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateCustomDomain(ctx, store.CustomDomain{OwnerType: "user", OwnerID: owner.ID, Domain: "*.wild.example.org", IsWildcard: true, VerificationToken: "wild-verify-token"}, "user", owner.ID); err != nil {
		t.Fatal(err)
	}
	org, err := database.CreateOrganization(ctx, store.Organization{Slug: "domain-pages-org", Name: "Domain Pages Org", Visibility: "public"}, owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	orgDomain, err := database.CreateCustomDomain(ctx, store.CustomDomain{OwnerType: "org", OwnerID: org.ID, Domain: "org.example.org", VerificationToken: "org-verify-token"}, "user", owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	app.domainTXTLookup = func(context.Context, string) ([]string, error) {
		return []string{"verify-token", "org-verify-token"}, nil
	}
	app.issueDomainCert = func(context.Context, string) error { return nil }
	const apiToken = "usr_domain-pages-api-token"
	if err := database.CreateUserAPIToken(ctx, store.UserAPIToken{UserID: owner.ID, Name: "domain pages", TokenHash: service.HashToken(apiToken), TokenPrefix: "usr_", Scope: "global"}); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		path string
		want string
	}{
		{path: "/users/domains", want: "blog.example.org"},
		{path: "/users/domains/add", want: "Add a custom domain"},
		{path: "/users/domains/blog.example.org", want: "verify-token"},
		{path: "/orgs/domain-pages-org/domains", want: "org.example.org"},
		{path: "/orgs/domain-pages-org/domains/org.example.org", want: "org-verify-token"},
	} {
		request := httptest.NewRequest(http.MethodGet, test.path, nil)
		request.Header.Set("User-Agent", "Lynx/2.9.0")
		request.AddCookie(&http.Cookie{Name: userSessionCookie, Value: sessionToken})
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), test.want) || strings.Contains(response.Body.String(), "<script") {
			t.Errorf("GET %s returned %d without expected no-JS content %q: %s", test.path, response.Code, test.want, response.Body.String())
		}
	}
	if domain.Domain != "blog.example.org" {
		t.Fatalf("created domain = %q", domain.Domain)
	}
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/users/domains", nil))
	if response.Code != http.StatusSeeOther {
		t.Fatalf("unauthenticated domains page returned %d", response.Code)
	}
	for _, test := range []struct {
		method string
		path   string
		body   string
		status int
	}{
		{method: http.MethodGet, path: "/api/v1/orgs/domain-pages-org/domains", status: http.StatusOK},
		{method: http.MethodPost, path: "/api/v1/orgs/domain-pages-org/domains", body: `{"domain":"api.example.org"}`, status: http.StatusCreated},
		{method: http.MethodGet, path: "/api/v1/orgs/domain-pages-org/domains/org.example.org", status: http.StatusOK},
		{method: http.MethodGet, path: "/api/v1/orgs/domain-pages-org/domains/org.example.org/dns", status: http.StatusOK},
		{method: http.MethodPost, path: "/api/v1/orgs/domain-pages-org/domains/org.example.org/verify", status: http.StatusOK},
		{method: http.MethodPost, path: "/api/v1/users/domains/blog.example.org/verify", status: http.StatusOK},
		{method: http.MethodGet, path: "/api/v1/orgs/domain-pages-org/domains/org.example.org/ssl", status: http.StatusOK},
		{method: http.MethodPost, path: "/api/v1/users/domains/blog.example.org/ssl", body: `{"challenge":"auto"}`, status: http.StatusOK},
		{method: http.MethodPost, path: "/api/v1/users/domains/%2A.wild.example.org/ssl", body: `{"challenge":"auto"}`, status: http.StatusBadRequest},
		{method: http.MethodPost, path: "/api/v1/users/domains/%2A.wild.example.org/ssl", body: `{"challenge":"dns-01"}`, status: http.StatusBadRequest},
	} {
		request := httptest.NewRequest(test.method, test.path, strings.NewReader(test.body))
		request.Header.Set("Authorization", "Bearer "+apiToken)
		request.Header.Set("Content-Type", "application/json")
		request.AddCookie(&http.Cookie{Name: userSessionCookie, Value: sessionToken})
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		if response.Code != test.status {
			t.Errorf("%s %s returned %d, want %d: %s", test.method, test.path, response.Code, test.status, response.Body.String())
		}
	}
	if orgDomain.Domain != "org.example.org" {
		t.Fatalf("created organization domain = %q", orgDomain.Domain)
	}
}

func TestWithScheduledPeerFeed(t *testing.T) {
	called := false
	ctx := WithScheduledPeerFeed(context.Background(), func(context.Context) error {
		called = true
		return nil
	})
	run := scheduledPeerFeed(ctx)
	if run == nil {
		t.Fatal("scheduled peer feed callback was not retained")
	}
	if err := run(ctx); err != nil || !called {
		t.Fatalf("scheduled peer feed callback result: called=%t err=%v", called, err)
	}
}
