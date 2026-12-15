package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestAdminRoleAPIAndNoJavaScriptManagementPage(t *testing.T) {
	app := newPreferenceTestApp(t)
	ctx := context.Background()
	admin := store.Admin{Username: "roles-admin", Email: "roles-admin@example.test", PasswordHash: "unused"}
	if err := app.Store.CreateAdmin(ctx, admin); err != nil {
		t.Fatal(err)
	}
	admin, err := app.Store.AdminByUsername(ctx, admin.Username)
	if err != nil {
		t.Fatal(err)
	}
	const token = "adm_roles_management_test"
	if err := app.Store.CreateAdminAPIToken(ctx, store.AdminAPIToken{AdminID: admin.ID, Name: "role management", TokenHash: service.HashToken(token), TokenPrefix: token[:12], Scope: "global"}); err != nil {
		t.Fatal(err)
	}
	call := func(method, path, body string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, path, strings.NewReader(body))
		request.Header.Set("Authorization", "Bearer "+token)
		request.Header.Set("Accept", "application/json")
		if body != "" {
			request.Header.Set("Content-Type", "application/json")
		}
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		return response
	}
	base := "/api/v1/server/administration/roles"
	listed := call(http.MethodGet, base, "")
	var rolesResponse struct {
		Data []store.ServerRole `json:"data"`
	}
	if listed.Code != http.StatusOK || json.Unmarshal(listed.Body.Bytes(), &rolesResponse) != nil || len(rolesResponse.Data) != 3 {
		t.Fatalf("built-in role list = %d %s", listed.Code, listed.Body.String())
	}
	var builtInUserID int64
	for _, role := range rolesResponse.Data {
		if role.Name == "user" {
			builtInUserID = role.ID
		}
	}
	created := call(http.MethodPost, base, `{"name":"readonly","permissions":["read"]}`)
	var createdResponse struct {
		Data store.ServerRole `json:"data"`
	}
	if created.Code != http.StatusCreated || json.Unmarshal(created.Body.Bytes(), &createdResponse) != nil || createdResponse.Data.Name != "readonly" {
		t.Fatalf("role create = %d %s", created.Code, created.Body.String())
	}
	user := store.User{Username: "custom-role-user", Email: "custom-role-user@example.test", PasswordHash: "unused"}
	if err := app.Store.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	user, err = app.Store.UserByUsername(ctx, user.Username)
	if err != nil {
		t.Fatal(err)
	}
	roleChange := call(http.MethodPut, "/api/v1/server/administration/moderation/users/"+user.ID+"/role", `{"role":"readonly"}`)
	if roleChange.Code != http.StatusOK {
		t.Fatalf("user role assignment returned %d: %s", roleChange.Code, roleChange.Body.String())
	}
	user, err = app.Store.UserByID(ctx, user.ID)
	if err != nil || user.Role != "readonly" {
		t.Fatalf("assigned user role = %+v, %v", user, err)
	}
	if response := call(http.MethodPatch, base+"/"+strconv.FormatInt(builtInUserID, 10), `{"name":"changed","permissions":["read"]}`); response.Code != http.StatusForbidden {
		t.Fatalf("built-in update returned %d: %s", response.Code, response.Body.String())
	}
	if response := call(http.MethodDelete, base+"/"+strconv.FormatInt(createdResponse.Data.ID, 10), `{"replacement_role_id":`+strconv.FormatInt(builtInUserID, 10)+`}`); response.Code != http.StatusOK {
		t.Fatalf("custom role delete returned %d: %s", response.Code, response.Body.String())
	}
	user, err = app.Store.UserByID(ctx, user.ID)
	if err != nil || user.Role != "user" {
		t.Fatalf("replacement role assignment = %+v, %v", user, err)
	}
	if err := app.Store.CreateSession(ctx, store.Session{TokenHash: service.HashToken("role-page-session"), AdminID: admin.ID, CSRFHash: service.HashToken("role-page-csrf"), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	page := httptest.NewRequest(http.MethodGet, "/server/administration/roles", nil)
	page.AddCookie(&http.Cookie{Name: "admin_session", Value: "role-page-session"})
	pageResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(pageResponse, page)
	if pageResponse.Code != http.StatusOK || strings.Contains(strings.ToLower(pageResponse.Body.String()), "<script") || !strings.Contains(pageResponse.Body.String(), "Built-in") || !strings.Contains(pageResponse.Body.String(), `name="permissions"`) {
		t.Fatalf("role page returned %d or lacked no-JS controls", pageResponse.Code)
	}
	customRole, err := app.Store.CreateServerRole(ctx, "page_editor", []string{"read", "write"})
	if err != nil {
		t.Fatal(err)
	}
	detail := httptest.NewRequest(http.MethodGet, "/server/administration/users/roles/"+strconv.FormatInt(customRole.ID, 10), nil)
	detail.AddCookie(&http.Cookie{Name: "admin_session", Value: "role-page-session"})
	detailResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(detailResponse, detail)
	if detailResponse.Code != http.StatusOK || !strings.Contains(detailResponse.Body.String(), `value="page_editor"`) || !strings.Contains(detailResponse.Body.String(), `name="confirm"`) || !strings.Contains(detailResponse.Body.String(), `name="replacement_role_id"`) {
		t.Fatalf("role detail page returned %d or lacked edit and reassignment controls: %s", detailResponse.Code, detailResponse.Body.String())
	}
}
