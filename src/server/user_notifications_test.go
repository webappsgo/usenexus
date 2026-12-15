package server

import (
	"context"
	"io"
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

func TestUserNotificationCenterAndOwnerScopedActions(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	for _, user := range []store.User{
		{Username: "notice-owner", Email: "notice-owner@example.test", PasswordHash: "hash", Verified: true},
		{Username: "notice-other", Email: "notice-other@example.test", PasswordHash: "hash", Verified: true},
	} {
		if err := database.CreateUser(ctx, user); err != nil {
			t.Fatal(err)
		}
	}
	owner, err := database.UserByUsername(ctx, "notice-owner")
	if err != nil {
		t.Fatal(err)
	}
	other, err := database.UserByUsername(ctx, "notice-other")
	if err != nil {
		t.Fatal(err)
	}
	ownerNotice, err := database.CreateUserNotification(ctx, owner.ID, store.NotificationInput{Type: "security", Title: "Owner notice", Message: "Private owner notice."})
	if err != nil {
		t.Fatal(err)
	}
	otherNotice, err := database.CreateUserNotification(ctx, other.ID, store.NotificationInput{Type: "info", Title: "Other notice", Message: "Private other notice."})
	if err != nil {
		t.Fatal(err)
	}
	sessionToken, csrfToken := "notice-owner-session", "notice-owner-csrf"
	if err := database.CreateUserSession(ctx, store.UserSession{TokenHash: service.HashToken(sessionToken), CSRFHash: service.HashToken(csrfToken), UserID: owner.ID, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	apiToken := "usr_notice-owner-api-token"
	if err := database.CreateUserAPIToken(ctx, store.UserAPIToken{UserID: owner.ID, Name: "notification test", TokenHash: service.HashToken(apiToken), TokenPrefix: apiToken[:12], Scope: "global"}); err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	login := httptest.NewRecorder()
	app.Handler().ServeHTTP(login, negotiatedTestRequest(http.MethodGet, "/server/auth/login", nil))
	if login.Code != http.StatusOK || strings.Contains(login.Body.String(), `class="notification-bell"`) {
		t.Fatalf("logged-out header rendered a notification bell: %d %s", login.Code, login.Body.String())
	}
	pageRequest := negotiatedTestRequest(http.MethodGet, "/users/notifications", nil)
	pageRequest.AddCookie(&http.Cookie{Name: "user_session", Value: sessionToken})
	pageRequest.AddCookie(&http.Cookie{Name: "usenexus_user_csrf", Value: csrfToken})
	page := httptest.NewRecorder()
	app.Handler().ServeHTTP(page, pageRequest)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Owner notice") || strings.Contains(page.Body.String(), "Other notice") || !strings.Contains(page.Body.String(), `class="notification-bell"`) || !strings.Contains(page.Body.String(), "1 unread") || !strings.Contains(page.Body.String(), `class="badge badge-error badge-sm"`) {
		t.Fatalf("notification center returned %d or exposed another account: %s", page.Code, page.Body.String())
	}

	mark := negotiatedTestRequest(http.MethodPost, "/users/notifications/"+ownerNotice.ID+"/read", strings.NewReader("csrf_token="+url.QueryEscape(csrfToken)))
	mark.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	mark.AddCookie(&http.Cookie{Name: "user_session", Value: sessionToken})
	mark.AddCookie(&http.Cookie{Name: "usenexus_user_csrf", Value: csrfToken})
	marked := httptest.NewRecorder()
	app.Handler().ServeHTTP(marked, mark)
	if marked.Code != http.StatusSeeOther {
		t.Fatalf("owner notification action returned %d: %s", marked.Code, marked.Body.String())
	}
	pageRequest = negotiatedTestRequest(http.MethodGet, "/users/notifications", nil)
	pageRequest.AddCookie(&http.Cookie{Name: "user_session", Value: sessionToken})
	pageRequest.AddCookie(&http.Cookie{Name: "usenexus_user_csrf", Value: csrfToken})
	page = httptest.NewRecorder()
	app.Handler().ServeHTTP(page, pageRequest)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `class="notification-bell"`) || strings.Contains(page.Body.String(), `class="badge badge-error badge-sm"`) {
		t.Fatalf("zero-unread header state is incorrect: %d %s", page.Code, page.Body.String())
	}
	mark = negotiatedTestRequest(http.MethodPost, "/users/notifications/"+otherNotice.ID+"/read", strings.NewReader("csrf_token="+url.QueryEscape(csrfToken)))
	mark.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	mark.AddCookie(&http.Cookie{Name: "user_session", Value: sessionToken})
	mark.AddCookie(&http.Cookie{Name: "usenexus_user_csrf", Value: csrfToken})
	marked = httptest.NewRecorder()
	app.Handler().ServeHTTP(marked, mark)
	if marked.Code != http.StatusNotFound {
		t.Fatalf("cross-owner notification action returned %d: %s", marked.Code, marked.Body.String())
	}

	apiRequest := negotiatedTestRequest(http.MethodGet, "/api/v1/users/notifications", nil)
	apiRequest.Header.Set("Authorization", "Bearer "+apiToken)
	apiResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(apiResponse, apiRequest)
	if apiResponse.Code != http.StatusOK || !strings.Contains(apiResponse.Body.String(), "Owner notice") || strings.Contains(apiResponse.Body.String(), "Other notice") {
		t.Fatalf("owner notification API returned %d or exposed another account: %s", apiResponse.Code, apiResponse.Body.String())
	}
	apiMark := negotiatedTestRequest(http.MethodPost, "/api/v1/users/notifications/"+otherNotice.ID+"/read", nil)
	apiMark.Header.Set("Authorization", "Bearer "+apiToken)
	apiMarked := httptest.NewRecorder()
	app.Handler().ServeHTTP(apiMarked, apiMark)
	if apiMarked.Code != http.StatusNotFound {
		t.Fatalf("cross-owner API notification action returned %d: %s", apiMarked.Code, apiMarked.Body.String())
	}
	if _, err := database.CreateUserNotification(ctx, owner.ID, store.NotificationInput{Type: "info", Title: "API read-all notice", Message: "Mark this notice read."}); err != nil {
		t.Fatal(err)
	}
	apiMark = negotiatedTestRequest(http.MethodPost, "/api/v1/users/notifications/read-all", nil)
	apiMark.Header.Set("Authorization", "Bearer "+apiToken)
	apiMarked = httptest.NewRecorder()
	app.Handler().ServeHTTP(apiMarked, apiMark)
	if apiMarked.Code != http.StatusOK {
		t.Fatalf("API mark-all-read returned %d: %s", apiMarked.Code, apiMarked.Body.String())
	}
	if count, err := database.UnreadUserNotificationCount(ctx, owner.ID); err != nil || count != 0 {
		t.Fatalf("unread count after API mark-all-read = %d, %v", count, err)
	}
	apiRequest = negotiatedTestRequest(http.MethodDelete, "/api/v1/users/notifications", nil)
	apiRequest.Header.Set("Authorization", "Bearer "+apiToken)
	apiResponse = httptest.NewRecorder()
	app.Handler().ServeHTTP(apiResponse, apiRequest)
	if apiResponse.Code != http.StatusOK {
		t.Fatalf("notification API clear returned %d: %s", apiResponse.Code, apiResponse.Body.String())
	}
	ownerItems, err := database.ListUserNotifications(ctx, owner.ID, false)
	if err != nil || len(ownerItems) != 0 {
		t.Fatalf("owner notification history remains after clear: %#v, %v", ownerItems, err)
	}
	otherItems, err := database.ListUserNotifications(ctx, other.ID, false)
	if err != nil || len(otherItems) != 1 {
		t.Fatalf("another account's notification was changed: %#v, %v", otherItems, err)
	}
}

func TestUserNotificationPreferencePageAndAPIBindEventChannels(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := database.CreateUser(ctx, store.User{Username: "notification-prefs", Email: "notification-prefs@example.test", PasswordHash: "hash", Verified: true}); err != nil {
		t.Fatal(err)
	}
	user, err := database.UserByUsername(ctx, "notification-prefs")
	if err != nil {
		t.Fatal(err)
	}
	sessionToken, csrfToken, apiToken := "notification-prefs-session", "notification-prefs-csrf", "usr_notification-prefs-token"
	if err := database.CreateUserSession(ctx, store.UserSession{TokenHash: service.HashToken(sessionToken), CSRFHash: service.HashToken(csrfToken), UserID: user.ID, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateUserAPIToken(ctx, store.UserAPIToken{UserID: user.ID, Name: "preference test", TokenHash: service.HashToken(apiToken), TokenPrefix: apiToken[:12], Scope: "global"}); err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	pageRequest := negotiatedTestRequest(http.MethodGet, "/users/settings/notifications", nil)
	pageRequest.AddCookie(&http.Cookie{Name: "user_session", Value: sessionToken})
	pageRequest.AddCookie(&http.Cookie{Name: "usenexus_user_csrf", Value: csrfToken})
	page := httptest.NewRecorder()
	app.Handler().ServeHTTP(page, pageRequest)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Security notifications") || !strings.Contains(page.Body.String(), "API token created") || strings.Contains(page.Body.String(), "email_mentions") || strings.Contains(page.Body.String(), "email_digest") {
		t.Fatalf("notification preference page does not follow event schema: %d %s", page.Code, page.Body.String())
	}
	form := url.Values{
		"csrf_token":                      {csrfToken},
		"notification_form":               {"1"},
		"webui_api_token_created_present": {"1"},
		"webui_api_token_revoked_present": {"1"},
		"webui_api_token_revoked":         {"true"},
		"webui_profile_updated_present":   {"1"},
		"webui_profile_updated":           {"true"},
	}
	formRequest := negotiatedTestRequest(http.MethodPost, "/users/settings/notifications", strings.NewReader(form.Encode()))
	formRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	formRequest.AddCookie(&http.Cookie{Name: "user_session", Value: sessionToken})
	formRequest.AddCookie(&http.Cookie{Name: "usenexus_user_csrf", Value: csrfToken})
	formResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(formResponse, formRequest)
	if formResponse.Code != http.StatusSeeOther {
		t.Fatalf("notification preference form returned %d: %s", formResponse.Code, formResponse.Body.String())
	}

	apiRequest := negotiatedTestRequest(http.MethodPatch, "/api/v1/users/notifications/preferences", strings.NewReader(`{"notifications":{"webui":{"api_token_created":false}}}`))
	apiRequest.Header.Set("Authorization", "Bearer "+apiToken)
	apiRequest.Header.Set("Content-Type", "application/json")
	apiResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(apiResponse, apiRequest)
	if apiResponse.Code != http.StatusOK || !strings.Contains(apiResponse.Body.String(), `"api_token_created":false`) || !strings.Contains(apiResponse.Body.String(), `"password_changed":true`) {
		t.Fatalf("event preference API PATCH returned %d: %s", apiResponse.Code, apiResponse.Body.String())
	}
	apiRequest = negotiatedTestRequest(http.MethodPatch, "/api/v1/users/notifications/preferences", strings.NewReader(`{"notifications":{"webui":{"password_changed":false}}}`))
	apiRequest.Header.Set("Authorization", "Bearer "+apiToken)
	apiRequest.Header.Set("Content-Type", "application/json")
	apiResponse = httptest.NewRecorder()
	app.Handler().ServeHTTP(apiResponse, apiRequest)
	if apiResponse.Code != http.StatusUnprocessableEntity {
		t.Fatalf("required security preference update returned %d: %s", apiResponse.Code, apiResponse.Body.String())
	}
}
