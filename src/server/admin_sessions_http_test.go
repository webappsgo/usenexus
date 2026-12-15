package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestAdminOwnSessionsAPIAndPage(t *testing.T) {
	app := newPreferenceTestApp(t)
	ctx := context.Background()
	admin := store.Admin{Username: "session-admin", Email: "session-admin@example.test", PasswordHash: "unused"}
	if err := app.Store.CreateAdmin(ctx, admin); err != nil {
		t.Fatal(err)
	}
	admin, err := app.Store.AdminByUsername(ctx, admin.Username)
	if err != nil {
		t.Fatal(err)
	}
	const currentToken = "admin-current-session"
	const otherToken = "admin-other-session"
	const csrf = "admin-session-csrf"
	now := time.Now()
	for _, session := range []store.Session{
		{TokenHash: service.HashToken(currentToken), AdminID: admin.ID, CSRFHash: service.HashToken(csrf), ExpiresAt: now.Add(time.Hour), CreatedAt: now.Add(-time.Hour), LastActive: now.Add(-time.Minute), IPAddress: "192.0.2.10", UserAgent: "Current browser"},
		{TokenHash: service.HashToken(otherToken), AdminID: admin.ID, CSRFHash: service.HashToken("other-csrf"), ExpiresAt: now.Add(time.Hour), CreatedAt: now.Add(-2 * time.Hour), LastActive: now.Add(-time.Hour), IPAddress: "192.0.2.11", UserAgent: "Other browser"},
	} {
		if err := app.Store.CreateSession(ctx, session); err != nil {
			t.Fatal(err)
		}
	}
	const apiToken = "adm_own-sessions-api"
	if err := app.Store.CreateAdminAPIToken(ctx, store.AdminAPIToken{AdminID: admin.ID, Name: "sessions", TokenHash: service.HashToken(apiToken), TokenPrefix: apiToken[:12], Scope: "global"}); err != nil {
		t.Fatal(err)
	}
	base := "/api/v1/server/administration/session-admin/profile/security/sessions"
	request := httptest.NewRequest(http.MethodGet, base, nil)
	request.Header.Set("Accept", "application/json")
	request.AddCookie(&http.Cookie{Name: "admin_session", Value: currentToken})
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	var listed struct {
		Data []struct {
			ID        string `json:"id"`
			IP        string `json:"ip"`
			UserAgent string `json:"user_agent"`
			Current   bool   `json:"current"`
		} `json:"data"`
	}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &listed) != nil || len(listed.Data) != 2 {
		t.Fatalf("sessions GET = %d %s", response.Code, response.Body.String())
	}
	ids := make(map[string]bool)
	for _, item := range listed.Data {
		ids[item.ID] = true
		if item.Current && item.IP == "192.0.2.10" && item.UserAgent == "Current browser" {
			continue
		}
		if !item.Current && item.IP == "192.0.2.11" && item.UserAgent == "Other browser" {
			continue
		}
		t.Fatalf("session metadata/current marker = %#v", item)
	}
	if len(ids) != 2 {
		t.Fatalf("session IDs are not distinct: %#v", ids)
	}
	currentRequest := httptest.NewRequest(http.MethodDelete, base+"/"+adminSessionID(store.Session{TokenHash: service.HashToken(currentToken)}), nil)
	currentRequest.AddCookie(&http.Cookie{Name: "admin_session", Value: currentToken})
	currentRequest.AddCookie(&http.Cookie{Name: "usenexus_csrf", Value: csrf})
	currentRequest.Header.Set("X-CSRF-Token", csrf)
	currentResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(currentResponse, currentRequest)
	if currentResponse.Code != http.StatusConflict {
		t.Fatalf("current session DELETE = %d: %s", currentResponse.Code, currentResponse.Body.String())
	}
	var otherID string
	for _, item := range listed.Data {
		if !item.Current {
			otherID = item.ID
		}
	}
	deleteRequest := httptest.NewRequest(http.MethodDelete, base+"/"+otherID, nil)
	deleteRequest.Header.Set("Authorization", "Bearer "+apiToken)
	deleteResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(deleteResponse, deleteRequest)
	if deleteResponse.Code != http.StatusNoContent {
		t.Fatalf("other session DELETE = %d: %s", deleteResponse.Code, deleteResponse.Body.String())
	}

	page := httptest.NewRequest(http.MethodGet, "/server/administration/session-admin/profile/security", nil)
	page.AddCookie(&http.Cookie{Name: "admin_session", Value: currentToken})
	page.AddCookie(&http.Cookie{Name: "usenexus_csrf", Value: csrf})
	pageResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(pageResponse, page)
	if pageResponse.Code != http.StatusOK || !strings.Contains(pageResponse.Body.String(), "Active sessions") || !strings.Contains(pageResponse.Body.String(), "Current browser") {
		t.Fatalf("security page returned %d or lacks server-rendered sessions", pageResponse.Code)
	}
}
