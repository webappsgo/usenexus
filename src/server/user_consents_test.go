package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestUserConsentHistoryPageAndAPIOwnership(t *testing.T) {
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
		{Username: "consent-owner", Email: "owner@example.test", PasswordHash: "hash", Verified: true},
		{Username: "consent-other", Email: "other@example.test", PasswordHash: "hash", Verified: true},
	} {
		if err := database.CreateUser(ctx, user); err != nil {
			t.Fatal(err)
		}
	}
	owner, err := database.UserByUsername(ctx, "consent-owner")
	if err != nil {
		t.Fatal(err)
	}
	other, err := database.UserByUsername(ctx, "consent-other")
	if err != nil {
		t.Fatal(err)
	}
	sessionToken, csrfToken := "consent-owner-session", "consent-owner-csrf"
	if err := database.CreateUserSession(ctx, store.UserSession{TokenHash: service.HashToken(sessionToken), CSRFHash: service.HashToken(csrfToken), UserID: owner.ID, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	apiToken := "usr_consent-owner-api-token"
	if err := database.CreateUserAPIToken(ctx, store.UserAPIToken{UserID: owner.ID, Name: "consent test", TokenHash: service.HashToken(apiToken), TokenPrefix: apiToken[:12], Scope: "global"}); err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	if err := database.AppendUserConsents(ctx, owner.ID, "1", "account_update", []store.UserConsentInput{{Category: "preferences", Granted: true}}); err != nil {
		t.Fatal(err)
	}
	pageRequest := negotiatedTestRequest(http.MethodGet, "/users/consents", nil)
	pageRequest.AddCookie(&http.Cookie{Name: "user_session", Value: sessionToken})
	pageRequest.AddCookie(&http.Cookie{Name: "usenexus_user_csrf", Value: csrfToken})
	page := httptest.NewRecorder()
	app.Handler().ServeHTTP(page, pageRequest)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Consent history") || !strings.Contains(page.Body.String(), "policy 1") {
		t.Fatalf("consent history page returned %d: %s", page.Code, page.Body.String())
	}

	form := url.Values{"csrf_token": {csrfToken}, "consent_form": {"1"}, "preferences_present": {"1"}, "preferences": {"true"}, "analytics_present": {"1"}}
	post := negotiatedTestRequest(http.MethodPost, "/users/consents", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(&http.Cookie{Name: "user_session", Value: sessionToken})
	post.AddCookie(&http.Cookie{Name: "usenexus_user_csrf", Value: csrfToken})
	updated := httptest.NewRecorder()
	app.Handler().ServeHTTP(updated, post)
	if updated.Code != http.StatusSeeOther || updated.Header().Get("Location") != "/users/consents?updated=1" {
		t.Fatalf("consent form returned %d with location %q: %s", updated.Code, updated.Header().Get("Location"), updated.Body.String())
	}

	apiRequest := negotiatedTestRequest(http.MethodPatch, "/api/v1/users/consents", strings.NewReader(`{"consents":{"preferences":false,"analytics":true}}`))
	apiRequest.Header.Set("Authorization", "Bearer "+apiToken)
	apiRequest.Header.Set("Content-Type", "application/json")
	apiResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(apiResponse, apiRequest)
	if apiResponse.Code != http.StatusOK {
		t.Fatalf("consent API PATCH returned %d: %s", apiResponse.Code, apiResponse.Body.String())
	}
	var payload struct {
		Data consentResponse `json:"data"`
	}
	if err := json.Unmarshal(apiResponse.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if len(payload.Data.History) != 5 || payload.Data.History[0].Source != "account_update" || payload.Data.Latest["analytics"] != true || payload.Data.Latest["preferences"] != false {
		t.Fatalf("consent API response did not preserve latest values/history: %#v", payload.Data)
	}
	if payload.Data.History[0].PolicyVersion != config.Default().Server.Privacy.Consent.Policy.Version {
		t.Fatalf("consent API used caller policy version: %#v", payload.Data.History[0])
	}
	otherHistory, err := database.UserConsentHistory(ctx, other.ID)
	if err != nil || len(otherHistory) != 0 {
		t.Fatalf("other account received consent history: %#v, %v", otherHistory, err)
	}
}

func TestUserConsentAPIRejectsMalformedOrUnauthorizedChanges(t *testing.T) {
	database, err := store.Open(context.Background(), "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := database.CreateUser(context.Background(), store.User{Username: "consent-api-user", Email: "consent-api@example.test", PasswordHash: "hash", Verified: true}); err != nil {
		t.Fatal(err)
	}
	user, err := database.UserByUsername(context.Background(), "consent-api-user")
	if err != nil {
		t.Fatal(err)
	}
	token := "usr_consent-api-token"
	if err := database.CreateUserAPIToken(context.Background(), store.UserAPIToken{UserID: user.ID, Name: "consent test", TokenHash: service.HashToken(token), TokenPrefix: token[:12], Scope: "global"}); err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	for _, test := range []struct {
		name string
		body string
	}{
		{name: "essential cannot change", body: `{"consents":{"essential":false}}`},
		{name: "nonboolean value", body: `{"consents":{"analytics":"yes"}}`},
		{name: "unknown category", body: `{"consents":{"marketing":true}}`},
		{name: "extra field", body: `{"consents":{"analytics":true},"user_id":"other"}`},
		{name: "multiple JSON values", body: `{"consents":{"analytics":true}} {}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := negotiatedTestRequest(http.MethodPatch, "/api/v1/users/consents", strings.NewReader(test.body))
			request.Header.Set("Authorization", "Bearer "+token)
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()
			app.Handler().ServeHTTP(response, request)
			if response.Code != http.StatusBadRequest {
				t.Fatalf("invalid consent update returned %d: %s", response.Code, response.Body.String())
			}
		})
	}
	request := negotiatedTestRequest(http.MethodPatch, "/api/v1/users/consents", strings.NewReader(`{"consents":{"analytics":true}}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous consent update returned %d: %s", response.Code, response.Body.String())
	}
}

func TestUserConsentImportAPIValidatesAndAppendsCookieSnapshot(t *testing.T) {
	database, err := store.Open(context.Background(), "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := database.CreateUser(context.Background(), store.User{Username: "consent-import", Email: "consent-import@example.test", PasswordHash: "hash", Verified: true}); err != nil {
		t.Fatal(err)
	}
	user, err := database.UserByUsername(context.Background(), "consent-import")
	if err != nil {
		t.Fatal(err)
	}
	token := "usr_consent-import-token"
	if err := database.CreateUserAPIToken(context.Background(), store.UserAPIToken{UserID: user.ID, Name: "consent import", TokenHash: service.HashToken(token), TokenPrefix: token[:12], Scope: "global"}); err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	encoded := url.QueryEscape(`{"essential":true,"preferences":false,"analytics":true,"timestamp":` + strconv.FormatInt(time.Now().Unix(), 10) + `}`)
	request := negotiatedTestRequest(http.MethodPost, "/api/v1/users/consents/import", strings.NewReader(`{"cookie_consent":`+`"`+encoded+`"}`))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("consent import returned %d: %s", response.Code, response.Body.String())
	}
	history, err := database.UserConsentHistory(context.Background(), user.ID)
	if err != nil || len(history) != 3 || history[0].Source != "user_import" {
		t.Fatalf("consent import history = %#v, %v", history, err)
	}
	for _, malformed := range []string{
		url.QueryEscape(`{"essential":false,"preferences":true,"analytics":true,"timestamp":` + strconv.FormatInt(time.Now().Unix(), 10) + `}`),
		url.QueryEscape(`{"essential":true,"preferences":true,"analytics":true,"timestamp":0}`),
		url.QueryEscape(`{"essential":true,"preferences":true,"analytics":true,"timestamp":` + strconv.FormatInt(time.Now().Unix(), 10) + `,"owner_id":"other"}`),
	} {
		request = negotiatedTestRequest(http.MethodPost, "/api/v1/users/consents/import", strings.NewReader(`{"cookie_consent":"`+malformed+`"}`))
		request.Header.Set("Authorization", "Bearer "+token)
		request.Header.Set("Content-Type", "application/json")
		response = httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		if response.Code != http.StatusBadRequest {
			t.Fatalf("invalid cookie consent import returned %d: %s", response.Code, response.Body.String())
		}
	}
}
