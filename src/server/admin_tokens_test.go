package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/common/i18n"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestAdminTokenManagementPageAndAPI(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	admin := store.Admin{Username: "token-admin", Email: "token-admin@example.test", PasswordHash: "unused"}
	if err := database.CreateAdmin(ctx, admin); err != nil {
		t.Fatal(err)
	}
	otherAdmin := store.Admin{Username: "other-token-admin", Email: "other-token-admin@example.test", PasswordHash: "unused"}
	if err := database.CreateAdmin(ctx, otherAdmin); err != nil {
		t.Fatal(err)
	}
	otherAdmin, err = database.AdminByUsername(ctx, otherAdmin.Username)
	if err != nil {
		t.Fatal(err)
	}
	admin, err = database.AdminByUsername(ctx, admin.Username)
	if err != nil {
		t.Fatal(err)
	}
	apiToken, sessionToken, csrf := "adm_token-management-test", "token-admin-session", signedTestCSRF(t, database)
	if err := database.CreateAdminAPIToken(ctx, store.AdminAPIToken{AdminID: admin.ID, Name: "test token", TokenHash: service.HashToken(apiToken), TokenPrefix: apiToken[:12], Scope: "global"}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateAdminAPIToken(ctx, store.AdminAPIToken{AdminID: otherAdmin.ID, Name: "other admin token", TokenHash: service.HashToken("adm_other-admin-token"), TokenPrefix: "adm_other-ad", Scope: "global"}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateSession(ctx, store.Session{TokenHash: service.HashToken(sessionToken), AdminID: admin.ID, CSRFHash: service.HashToken(csrf), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))

	page := negotiatedTestRequest(http.MethodGet, "/server/administration/security/tokens", nil)
	page.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
	page.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
	pageResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(pageResponse, page)
	if pageResponse.Code != http.StatusOK || !strings.Contains(pageResponse.Body.String(), "test token") || strings.Contains(pageResponse.Body.String(), "other admin token") || !strings.Contains(pageResponse.Body.String(), `name="expiry_date"`) || strings.Contains(pageResponse.Body.String(), "adm_token-management-test") || strings.Contains(pageResponse.Body.String(), "<script") {
		t.Fatalf("token page response = %d: %s", pageResponse.Code, pageResponse.Body.String())
	}
	form := url.Values{"csrf_token": {csrf}, "action": {"create"}, "name": {"browser token"}, "scope": {"read"}, "expiry": {"7days"}}
	create := negotiatedTestRequest(http.MethodPost, "/server/administration/security/tokens", strings.NewReader(form.Encode()))
	create.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	create.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
	create.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
	created := httptest.NewRecorder()
	app.Handler().ServeHTTP(created, create)
	if created.Code != http.StatusCreated || !strings.Contains(created.Body.String(), "Copy this token now") || !strings.Contains(created.Body.String(), "adm_") || strings.Contains(created.Body.String(), "token_hash") {
		t.Fatalf("token creation response = %d: %s", created.Code, created.Body.String())
	}
	createdTokens, err := database.ListAdminAPITokens(ctx)
	if err != nil || len(createdTokens) != 3 || createdTokens[0].TokenHash == "" {
		t.Fatalf("created token was not persisted as a hash: %+v, %v", createdTokens, err)
	}

	list := negotiatedTestRequest(http.MethodGet, "/api/v1/server/administration/security/tokens", nil)
	list.Header.Set("Authorization", "Bearer "+apiToken)
	listed := httptest.NewRecorder()
	app.Handler().ServeHTTP(listed, list)
	if listed.Code != http.StatusOK || strings.Contains(listed.Body.String(), "token_hash") || strings.Contains(listed.Body.String(), apiToken) {
		t.Fatalf("token list leaked secret or returned %d: %s", listed.Code, listed.Body.String())
	}
	var response struct {
		Data []map[string]any `json:"data"`
	}
	if err := json.Unmarshal(listed.Body.Bytes(), &response); err != nil || len(response.Data) != 2 {
		t.Fatalf("token list response = %s, %v", listed.Body.String(), err)
	}
	var id int64
	for _, token := range response.Data {
		if token["name"] == "test token" {
			id = int64(token["id"].(float64))
		}
	}
	if id == 0 {
		t.Fatal("authenticated administrator token was not listed")
	}
	rotate := negotiatedTestRequest(http.MethodPost, "/api/v1/server/administration/security/tokens/"+strconv.FormatInt(id, 10)+"/rotate", nil)
	rotate.Header.Set("Authorization", "Bearer "+apiToken)
	rotated := httptest.NewRecorder()
	app.Handler().ServeHTTP(rotated, rotate)
	if rotated.Code != http.StatusOK || strings.Contains(rotated.Body.String(), apiToken) {
		t.Fatalf("token rotation response = %d: %s", rotated.Code, rotated.Body.String())
	}
	var rotatedResponse struct {
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rotated.Body.Bytes(), &rotatedResponse); err != nil || !strings.HasPrefix(rotatedResponse.Data.Token, "adm_") {
		t.Fatalf("rotated token response = %s, %v", rotated.Body.String(), err)
	}
	oldTokenRequest := negotiatedTestRequest(http.MethodGet, "/api/v1/server/administration/security/tokens", nil)
	oldTokenRequest.Header.Set("Authorization", "Bearer "+apiToken)
	oldTokenResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(oldTokenResponse, oldTokenRequest)
	if oldTokenResponse.Code != http.StatusUnauthorized {
		t.Fatalf("rotated token remained valid: %d", oldTokenResponse.Code)
	}
	newTokenRequest := negotiatedTestRequest(http.MethodGet, "/api/v1/server/administration/security/tokens", nil)
	newTokenRequest.Header.Set("Authorization", "Bearer "+rotatedResponse.Data.Token)
	newTokenResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(newTokenResponse, newTokenRequest)
	if newTokenResponse.Code != http.StatusOK {
		t.Fatalf("new token is not valid: %d %s", newTokenResponse.Code, newTokenResponse.Body.String())
	}
	revoke := negotiatedTestRequest(http.MethodDelete, "/api/v1/server/administration/security/tokens/"+strconv.FormatInt(id, 10), nil)
	revoke.Header.Set("Authorization", "Bearer "+rotatedResponse.Data.Token)
	revoked := httptest.NewRecorder()
	app.Handler().ServeHTTP(revoked, revoke)
	if revoked.Code != http.StatusOK {
		t.Fatalf("token revoke returned %d: %s", revoked.Code, revoked.Body.String())
	}
	remaining, err := database.ListAdminAPITokens(ctx)
	if err != nil || len(remaining) != 2 {
		t.Fatalf("token revoke left %d tokens: %v", len(remaining), err)
	}
}

func TestAdminTokenPageTemplateShowsRotationReminderForOldTokens(t *testing.T) {
	var body strings.Builder
	data := adminTokenPageData{
		Tokens:         []store.AdminAPIToken{{ID: 1, Name: "aged token", TokenPrefix: "adm_pref", TokenLast4: "wxyz", Scope: "read", CreatedAt: time.Now().Add(-91 * 24 * time.Hour)}},
		Expiries:       []adminTokenExpiryOption{{Value: "never", Label: "Never"}},
		Lang:           "en",
		ReminderBefore: time.Now().Add(-90 * 24 * time.Hour),
		ReminderDays:   90,
	}
	if err := adminTokenPageTemplate.Execute(&body, data); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(body.String(), "due for rotation") || !strings.Contains(body.String(), "adm_pref••••••••••••wxyz") {
		t.Fatalf("aged token page lacks its rotation reminder: %s", body.String())
	}
}

func TestMaskedTokenDisplayBoundsLegacyPrefixAndOmitsUnknownSuffix(t *testing.T) {
	if got := maskedTokenDisplay("adm_12345678", "wxyz"); got != "adm_1234••••••••••••wxyz" {
		t.Fatalf("masked token display = %q", got)
	}
	if got := maskedTokenDisplay("adm_12345678", ""); got != "adm_1234" {
		t.Fatalf("legacy token display = %q", got)
	}
}

func TestAdminTokenPageFormatsDatesForSelectedLocale(t *testing.T) {
	stamp := time.Date(2026, 4, 3, 14, 5, 0, 0, time.UTC)
	var body strings.Builder
	data := adminTokenPageData{Tokens: []store.AdminAPIToken{{ID: 1, Name: "localized", Scope: "read", ExpiresAt: &stamp, LastUsedAt: &stamp}}, Lang: "ar"}
	if err := adminTokenPageTemplate.Execute(&body, data); err != nil {
		t.Fatal(err)
	}
	formatted := i18n.FormatDateTime(stamp, "ar")
	if !strings.Contains(body.String(), formatted) {
		t.Fatalf("localized token dates omitted %q: %s", formatted, body.String())
	}
}
