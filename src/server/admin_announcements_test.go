package server

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestAdminAnnouncementsPageRequiresAdminSession(t *testing.T) {
	app := newPreferenceTestApp(t)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, negotiatedTestRequest(http.MethodGet, "/server/administration/announcements", nil))
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/auth/login?admin=1" {
		t.Fatalf("unauthenticated announcements page returned %d with location %q", response.Code, response.Header().Get("Location"))
	}
}

func TestAdminAnnouncementsPageRendersNoJavaScriptManagementForms(t *testing.T) {
	app := newPreferenceTestApp(t)
	var logs bytes.Buffer
	app.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	ctx := t.Context()
	if err := app.Store.CreatePrimaryAdmin(ctx, store.Admin{Username: "announcement-viewer", Email: "announcement-viewer@example.test", PasswordHash: "unused"}); err != nil {
		t.Fatal(err)
	}
	admin, err := app.Store.AdminByUsername(ctx, "announcement-viewer")
	if err != nil {
		t.Fatal(err)
	}
	const sessionToken, csrf = "announcement-view-session", "announcement-view-csrf"
	if err := app.Store.CreateSession(ctx, store.Session{TokenHash: service.HashToken(sessionToken), AdminID: admin.ID, CSRFHash: service.HashToken(csrf), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	app.updateConfig(func(cfg *appConfig) {
		cfg.Web.Announcements = config.WebAnnouncementsConfig{Enabled: true, Messages: []config.AnnouncementMessage{{ID: "planned-maintenance", Type: "warning", Title: "Planned maintenance", Message: "Service <b>will pause</b>.", Start: "2030-01-01T02:00:00Z", End: "2030-01-01T04:00:00Z", Dismissible: true}}}
	})
	request := negotiatedTestRequest(http.MethodGet, "/server/administration/announcements", nil)
	request.AddCookie(&http.Cookie{Name: app.adminSessionCookieName(), Value: sessionToken})
	request.AddCookie(&http.Cookie{Name: "usenexus_csrf", Value: csrf})
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("announcements page returned %d: %s; logs: %s", response.Code, response.Body.String(), logs.String())
	}
	body := response.Body.String()
	for _, expected := range []string{
		"Announcement settings", "Announcement list", "Add announcement", "Edit Planned maintenance",
		"name=\"action\" value=\"add\"", "name=\"action\" value=\"update\"", "name=\"action\" value=\"delete\"",
		"method=\"post\" action=\"/server/administration/announcements\"", "name=\"csrf_token\" value=\"announcement-view-csrf\"",
		"Service &lt;b&gt;will pause&lt;/b&gt;.", "name=\"confirm_delete\"",
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("announcements page omits %q", expected)
		}
	}
}

func TestAdminAnnouncementsCreateAndPersistWithCSRF(t *testing.T) {
	app := newPreferenceTestApp(t)
	useTestConfigFile(t, app)
	ctx := t.Context()
	if err := app.Store.CreatePrimaryAdmin(ctx, store.Admin{Username: "announcement-admin", Email: "announcement-admin@example.test", PasswordHash: "unused"}); err != nil {
		t.Fatal(err)
	}
	admin, err := app.Store.AdminByUsername(ctx, "announcement-admin")
	if err != nil {
		t.Fatal(err)
	}
	const sessionToken, csrf = "announcement-admin-session", "announcement-admin-csrf"
	if err := app.Store.CreateSession(ctx, store.Session{TokenHash: service.HashToken(sessionToken), AdminID: admin.ID, CSRFHash: service.HashToken(csrf), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	form := url.Values{
		"csrf_token":  {csrf},
		"action":      {"add"},
		"id":          {"maintenance-window"},
		"type":        {"warning"},
		"title":       {"Maintenance"},
		"message":     {"A short maintenance window is scheduled."},
		"start":       {"2030-01-01T02:00"},
		"end":         {"2030-01-01T04:00"},
		"dismissible": {"true"},
	}
	request := negotiatedTestRequest(http.MethodPost, "/server/administration/announcements", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: app.adminSessionCookieName(), Value: sessionToken})
	request.AddCookie(&http.Cookie{Name: "usenexus_csrf", Value: csrf})
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || !strings.Contains(response.Header().Get("Location"), "Announcement+settings+saved") {
		t.Fatalf("announcement create returned %d, location %q, body %s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	want := config.WebAnnouncementsConfig{Enabled: true, Messages: []config.AnnouncementMessage{{ID: "maintenance-window", Type: "warning", Title: "Maintenance", Message: "A short maintenance window is scheduled.", Start: "2030-01-01T02:00:00Z", End: "2030-01-01T04:00:00Z", Dismissible: true}}}
	if got := app.configSnapshot().Web.Announcements; len(got.Messages) != 1 || got.Messages[0] != want.Messages[0] {
		t.Fatalf("in-memory announcement settings = %+v, want %+v", got, want)
	}
	loaded, err := config.LoadAnnouncementSettings(app.ConfigPath)
	if err != nil || len(loaded.Messages) != 1 || loaded.Messages[0] != want.Messages[0] {
		t.Fatalf("persisted announcement settings = %+v, %v; want %+v", loaded, err, want)
	}
}

func TestAdminAnnouncementsRejectInvalidSettingsWithoutSaving(t *testing.T) {
	app := newPreferenceTestApp(t)
	useTestConfigFile(t, app)
	form := url.Values{"action": {"add"}, "id": {"Bad ID"}, "type": {"warning"}, "title": {"Title"}, "message": {"Message"}}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/announcements", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	settings, err := updateAnnouncementSettings(app.configSnapshot().Web.Announcements, request)
	if err == nil || len(settings.Messages) != 0 {
		t.Fatalf("invalid announcement settings result = %+v, %v", settings, err)
	}
}

func TestAnnouncementSettingsUpdateDeleteAndValidation(t *testing.T) {
	initial := config.WebAnnouncementsConfig{Enabled: true, Messages: []config.AnnouncementMessage{{ID: "old-notice", Type: "info", Title: "Old title", Message: "Old message"}}}
	tests := []struct {
		name      string
		form      url.Values
		wantError string
		want      config.WebAnnouncementsConfig
	}{
		{
			name: "disable announcements",
			form: url.Values{"action": {"enabled"}},
			want: config.WebAnnouncementsConfig{Messages: initial.Messages},
		},
		{
			name: "update message",
			form: url.Values{"action": {"update"}, "original_id": {"old-notice"}, "id": {"new-notice"}, "type": {"success"}, "title": {"New title"}, "message": {"New message"}, "start": {"2031-05-02T03:04"}, "end": {"2031-05-02T04:05"}, "dismissible": {"true"}},
			want: config.WebAnnouncementsConfig{Enabled: true, Messages: []config.AnnouncementMessage{{ID: "new-notice", Type: "success", Title: "New title", Message: "New message", Start: "2031-05-02T03:04:00Z", End: "2031-05-02T04:05:00Z", Dismissible: true}}},
		},
		{
			name: "delete message",
			form: url.Values{"action": {"delete"}, "id": {"old-notice"}, "confirm_delete": {"yes"}},
			want: config.WebAnnouncementsConfig{Enabled: true},
		},
		{
			name:      "delete requires confirmation",
			form:      url.Values{"action": {"delete"}, "id": {"old-notice"}},
			wantError: "confirm removal",
		},
		{
			name:      "update missing message",
			form:      url.Values{"action": {"update"}, "original_id": {"missing"}},
			wantError: "no longer exists",
		},
		{
			name:      "delete missing message",
			form:      url.Values{"action": {"delete"}, "id": {"missing"}, "confirm_delete": {"yes"}},
			wantError: "no longer exists",
		},
		{
			name:      "unknown action",
			form:      url.Values{"action": {"unknown"}},
			wantError: "supported announcement action",
		},
		{
			name:      "invalid time",
			form:      url.Values{"action": {"add"}, "id": {"new-notice"}, "type": {"info"}, "title": {"Title"}, "message": {"Message"}, "start": {"not-a-time"}},
			wantError: "valid date and time",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/server/administration/announcements", strings.NewReader(test.form.Encode()))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if err := request.ParseForm(); err != nil {
				t.Fatal(err)
			}
			got, err := updateAnnouncementSettings(initial, request)
			if test.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), test.wantError) {
					t.Fatalf("updateAnnouncementSettings() error = %v, want containing %q", err, test.wantError)
				}
				if len(got.Messages) != len(initial.Messages) || got.Messages[0] != initial.Messages[0] {
					t.Fatalf("invalid update changed existing message: %+v", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("updateAnnouncementSettings() error = %v", err)
			}
			if got.Enabled != test.want.Enabled || len(got.Messages) != len(test.want.Messages) {
				t.Fatalf("updated settings = %+v, want %+v", got, test.want)
			}
			for index := range got.Messages {
				if got.Messages[index] != test.want.Messages[index] {
					t.Errorf("message %d = %+v, want %+v", index, got.Messages[index], test.want.Messages[index])
				}
			}
		})
	}
}

func TestAdminAnnouncementsAPIReplacesAndValidatesSettings(t *testing.T) {
	app := newPreferenceTestApp(t)
	useTestConfigFile(t, app)
	app.operatorToken = "adm_announcements-test-token"
	call := func(method, body string) *httptest.ResponseRecorder {
		request := negotiatedTestRequest(method, "/api/v1/server/administration/announcements", strings.NewReader(body))
		request.Header.Set("Authorization", "Bearer "+app.operatorToken)
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		return response
	}
	const body = `{"web":{"announcements":{"enabled":true,"messages":[{"id":"api-maintenance","type":"warning","title":"Maintenance","message":"Brief outage","start":"2032-01-01T00:00:00Z","end":"2032-01-01T01:00:00Z","dismissible":true}]}}}`
	updated := call(http.MethodPatch, body)
	if updated.Code != http.StatusOK {
		t.Fatalf("announcement API update returned %d: %s", updated.Code, updated.Body.String())
	}
	want := config.AnnouncementMessage{ID: "api-maintenance", Type: "warning", Title: "Maintenance", Message: "Brief outage", Start: "2032-01-01T00:00:00Z", End: "2032-01-01T01:00:00Z", Dismissible: true}
	live := app.configSnapshot().Web.Announcements
	if !live.Enabled || len(live.Messages) != 1 || live.Messages[0] != want {
		t.Fatalf("live announcement settings = %+v", live)
	}
	loaded, err := config.LoadAnnouncementSettings(app.ConfigPath)
	if err != nil || len(loaded.Messages) != 1 || loaded.Messages[0] != want {
		t.Fatalf("persisted announcement settings = %+v, %v", loaded, err)
	}
	read := call(http.MethodGet, "")
	if read.Code != http.StatusOK || !strings.Contains(read.Body.String(), `"web":{"announcements"`) || !strings.Contains(read.Body.String(), `"api-maintenance"`) {
		t.Fatalf("announcement API GET returned %d: %s", read.Code, read.Body.String())
	}
	invalid := call(http.MethodPatch, `{"web":{"announcements":{"enabled":true,"messages":[{"id":"same","type":"info","title":"One","message":"First"},{"id":"same","type":"info","title":"Two","message":"Second"}]}}}`)
	if invalid.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid announcement API update returned %d: %s", invalid.Code, invalid.Body.String())
	}
	if got := app.configSnapshot().Web.Announcements.Messages[0]; got != want {
		t.Fatalf("invalid API update changed live configuration: %+v", got)
	}
}
