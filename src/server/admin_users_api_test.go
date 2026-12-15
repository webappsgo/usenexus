package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/usenexus/src/server/store"
)

func TestAdminUsersAPIOnlyReturnsMaskedUserSummaries(t *testing.T) {
	app := newPreferenceTestApp(t)
	ctx := context.Background()
	const token = "adm_moderation-list-test"
	createModerationAdminToken(t, app, token)
	user := store.User{Username: "masked-summary", Email: "johndoe@example.com", PasswordHash: "unused", Verified: true}
	if err := app.Store.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/users", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	app.adminUsersAPI(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("admin user listing returned %d: %s", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), user.Email) || !strings.Contains(response.Body.String(), "j***e@e***.com") {
		t.Fatalf("admin user listing did not mask the email: %s", response.Body.String())
	}
	var result struct {
		Data []map[string]any `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	for _, item := range result.Data {
		if _, exists := item["password_hash"]; exists {
			t.Fatalf("admin user summary contains a password field: %#v", item)
		}
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/moderation/users?q=masked&status=active&role=user&limit=5", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	app.adminUsersAPI(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("filtered admin user listing returned %d: %s", response.Code, response.Body.String())
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil || len(result.Data) != 1 || result.Data[0]["username"] != "masked-summary" {
		t.Fatalf("filtered admin user listing = %#v, error = %v", result.Data, err)
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/moderation/users?status=unknown", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	app.adminUsersAPI(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("invalid status filter returned %d: %s", response.Code, response.Body.String())
	}
}
