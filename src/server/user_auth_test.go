package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestRegularUserRegistrationProfileTokensAndSessions(t *testing.T) {
	database, err := store.Open(context.Background(), "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	cfg := config.Default()
	cfg.Users.RequireEmailVerification = false
	app := New(cfg, database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))

	register := httptest.NewRecorder()
	app.Handler().ServeHTTP(register, negotiatedTestRequest(http.MethodGet, "/server/auth/register", nil))
	if register.Code != http.StatusOK {
		t.Fatalf("registration form returned %d", register.Code)
	}
	if strings.Contains(register.Body.String(), "ZgotmplZ") {
		t.Fatal("registration field attributes were rejected by the HTML template")
	}
	csrfMatches := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`).FindAllStringSubmatch(register.Body.String(), -1)
	if len(csrfMatches) == 0 {
		t.Fatal("registration form has no CSRF token")
	}
	csrfCookie := cookieNamed(t, register.Result().Cookies(), userCSRFCookie)
	form := url.Values{"csrf_token": {csrfMatches[len(csrfMatches)-1][1]}, "username": {"reader-one"}, "email": {"reader@example.test"}, "password": {"CorrectHorseBattery9"}, "password_confirm": {"CorrectHorseBattery9"}}
	post := negotiatedTestRequest(http.MethodPost, "/server/auth/register", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(csrfCookie)
	created := httptest.NewRecorder()
	app.Handler().ServeHTTP(created, post)
	if created.Code != http.StatusSeeOther {
		t.Fatalf("registration returned %d: %s", created.Code, created.Body.String())
	}
	sessionCookie := cookieNamed(t, created.Result().Cookies(), userSessionCookie)
	csrfCookie = cookieNamed(t, created.Result().Cookies(), userCSRFCookie)

	for _, path := range []string{"/users", "/users/profile", "/users/sessions", "/users/tokens"} {
		response := httptest.NewRecorder()
		request := negotiatedTestRequest(http.MethodGet, path, nil)
		request.AddCookie(sessionCookie)
		request.AddCookie(csrfCookie)
		app.Handler().ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("GET %s returned %d: %s", path, response.Code, response.Body.String())
		}
		if path == "/users/sessions" && strings.Contains(response.Body.String(), "TokenHash") {
			t.Fatal("session page exposed an internal token hash")
		}
	}

	profileForm := url.Values{"csrf_token": {csrfCookie.Value}, "display_name": {"Reader One"}, "notification_email": {"notify@example.test"}, "timezone": {"UTC"}}
	profilePost := negotiatedTestRequest(http.MethodPost, "/users/profile", strings.NewReader(profileForm.Encode()))
	profilePost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	profilePost.AddCookie(sessionCookie)
	profilePost.AddCookie(csrfCookie)
	profileResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(profileResponse, profilePost)
	if profileResponse.Code != http.StatusSeeOther {
		t.Fatalf("profile update returned %d: %s", profileResponse.Code, profileResponse.Body.String())
	}

	tokenForm := url.Values{"csrf_token": {csrfCookie.Value}, "name": {"test token"}}
	tokenPost := negotiatedTestRequest(http.MethodPost, "/users/tokens", strings.NewReader(tokenForm.Encode()))
	tokenPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokenPost.AddCookie(sessionCookie)
	tokenPost.AddCookie(csrfCookie)
	tokenResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(tokenResponse, tokenPost)
	if tokenResponse.Code != http.StatusCreated || !strings.Contains(tokenResponse.Body.String(), "Copy this token now") {
		t.Fatalf("token creation returned %d: %s", tokenResponse.Code, tokenResponse.Body.String())
	}
	apiToken := regexp.MustCompile(`usr_[A-Za-z0-9_-]+`).FindString(tokenResponse.Body.String())
	if apiToken == "" {
		t.Fatal("created API token was not displayed once")
	}
	createdToken, err := database.UserAPITokenByHash(context.Background(), service.HashToken(apiToken), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	rotateForm := url.Values{"csrf_token": {csrfCookie.Value}}
	rotatePost := negotiatedTestRequest(http.MethodPost, "/users/tokens/"+strconv.FormatInt(createdToken.ID, 10)+"/rotate", strings.NewReader(rotateForm.Encode()))
	rotatePost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rotatePost.AddCookie(sessionCookie)
	rotatePost.AddCookie(csrfCookie)
	rotateResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(rotateResponse, rotatePost)
	if rotateResponse.Code != http.StatusSeeOther || rotateResponse.Header().Get("Location") != "/users/tokens" {
		t.Fatalf("token rotation returned %d: %s", rotateResponse.Code, rotateResponse.Body.String())
	}
	rotatedPageRequest := negotiatedTestRequest(http.MethodGet, "/users/tokens", nil)
	rotatedPageRequest.AddCookie(sessionCookie)
	rotatedPageRequest.AddCookie(csrfCookie)
	rotatedPage := httptest.NewRecorder()
	app.Handler().ServeHTTP(rotatedPage, rotatedPageRequest)
	rotatedToken := regexp.MustCompile(`usr_[A-Za-z0-9_-]+`).FindString(rotatedPage.Body.String())
	if rotatedPage.Code != http.StatusOK || rotatedToken == "" || rotatedToken == apiToken || rotatedPage.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("rotated token was not delivered once without caching: %d %s", rotatedPage.Code, rotatedPage.Body.String())
	}
	if _, err := database.UserAPITokenByHash(context.Background(), service.HashToken(apiToken), time.Now()); err == nil {
		t.Fatal("old user API token remained valid after rotation")
	}
	rotatedTokenRow, err := database.UserAPITokenByID(context.Background(), createdToken.UserID, createdToken.ID)
	if err != nil || rotatedTokenRow.TokenPrefix != rotatedToken[:8] || rotatedTokenRow.TokenLast4 != rotatedToken[len(rotatedToken)-4:] {
		t.Fatalf("rotated token row = %+v, %v", rotatedTokenRow, err)
	}
	listRequest := negotiatedTestRequest(http.MethodGet, "/api/v1/users/tokens", nil)
	listRequest.Header.Set("Authorization", "Bearer "+rotatedToken)
	listResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(listResponse, listRequest)
	if listResponse.Code != http.StatusOK || !strings.Contains(listResponse.Body.String(), `"ok":true`) || !strings.Contains(listResponse.Body.String(), `"data"`) {
		t.Fatalf("read-scoped token could not list tokens: %d %s", listResponse.Code, listResponse.Body.String())
	}
	secondRotatedPageRequest := negotiatedTestRequest(http.MethodGet, "/users/tokens", nil)
	secondRotatedPageRequest.AddCookie(sessionCookie)
	secondRotatedPageRequest.AddCookie(csrfCookie)
	secondRotatedPage := httptest.NewRecorder()
	app.Handler().ServeHTTP(secondRotatedPage, secondRotatedPageRequest)
	if strings.Contains(secondRotatedPage.Body.String(), rotatedToken) {
		t.Fatal("rotated token was shown more than once")
	}
	writeRequest := negotiatedTestRequest(http.MethodPost, "/api/v1/users/tokens", strings.NewReader(`{"name":"nested"}`))
	writeRequest.Header.Set("Authorization", "Bearer "+rotatedToken)
	writeRequest.Header.Set("Content-Type", "application/json")
	writeResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(writeResponse, writeRequest)
	if writeResponse.Code != http.StatusForbidden || !strings.Contains(writeResponse.Body.String(), `"error":"FORBIDDEN"`) {
		t.Fatalf("read-scoped token write returned %d: %s", writeResponse.Code, writeResponse.Body.String())
	}
	deleteForm := url.Values{"csrf_token": {csrfCookie.Value}}
	deleteToken := negotiatedTestRequest(http.MethodPost, "/users/tokens/"+strconv.FormatInt(createdToken.ID, 10)+"/delete", strings.NewReader(deleteForm.Encode()))
	deleteToken.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	deleteToken.AddCookie(sessionCookie)
	deleteToken.AddCookie(csrfCookie)
	deleteResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(deleteResponse, deleteToken)
	if deleteResponse.Code != http.StatusSeeOther || deleteResponse.Header().Get("Location") != "/users/tokens" {
		t.Fatalf("token deletion returned %d: %s", deleteResponse.Code, deleteResponse.Body.String())
	}
	if _, err := database.UserAPITokenByHash(context.Background(), service.HashToken(rotatedToken), time.Now()); err == nil {
		t.Fatal("deleted user API token remained valid")
	}
}

func TestEmailVerificationTTLUsesValidatedConfiguration(t *testing.T) {
	app := &App{Config: config.Default()}
	app.Config.Users.Registration.EmailVerifyTTL = "72h"
	if got := app.emailVerificationTTL(); got != 72*time.Hour {
		t.Fatalf("configured email verification TTL = %s, want 72h", got)
	}
	app.Config.Users.Registration.EmailVerifyTTL = "8d"
	if got := app.emailVerificationTTL(); got != 48*time.Hour {
		t.Fatalf("out-of-range email verification TTL = %s, want safe 48h fallback", got)
	}
}

func cookieNamed(t *testing.T, cookies []*http.Cookie, name string) *http.Cookie {
	t.Helper()
	for index := len(cookies) - 1; index >= 0; index-- {
		if cookies[index].Name == name {
			return cookies[index]
		}
	}
	t.Fatalf("cookie %q not found", name)
	return nil
}

func TestRegularUserAPILoginAndRegistrationMode(t *testing.T) {
	database, err := store.Open(context.Background(), "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	hash, err := service.HashPassword("CorrectHorseBattery9")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CreateUser(context.Background(), store.User{Username: "api-reader", Email: "api@example.test", PasswordHash: hash, Verified: true}); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Users.RegistrationMode = "private"
	cfg.Users.Registration.Mode = "private"
	app := New(cfg, database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))

	registration := httptest.NewRecorder()
	app.Handler().ServeHTTP(registration, negotiatedTestRequest(http.MethodGet, "/server/auth/register", nil))
	if registration.Code != http.StatusNotFound {
		t.Fatalf("private registration returned %d", registration.Code)
	}

	login := negotiatedTestRequest(http.MethodPost, "/api/v1/server/auth/login", strings.NewReader(`{"identifier":"api-reader","password":"CorrectHorseBattery9"}`))
	login.Header.Set("Content-Type", "application/json")
	loginResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(loginResponse, login)
	if loginResponse.Code != http.StatusOK {
		t.Fatalf("API login returned %d: %s", loginResponse.Code, loginResponse.Body.String())
	}
	var result struct {
		OK   bool `json:"ok"`
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(loginResponse.Body.Bytes(), &result); err != nil || !result.OK || result.Data.Token == "" {
		t.Fatalf("API login token response = %+v, %v", result, err)
	}
	request := negotiatedTestRequest(http.MethodGet, "/api/v1/users/tokens", nil)
	request.Header.Set("Authorization", "Bearer "+result.Data.Token)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("session bearer token could not authenticate API: %d %s", response.Code, response.Body.String())
	}
	create := negotiatedTestRequest(http.MethodPost, "/api/v1/users/tokens", strings.NewReader(`{"name":"api-created","scope":"read"}`))
	create.Header.Set("Authorization", "Bearer "+result.Data.Token)
	create.Header.Set("Content-Type", "application/json")
	created := httptest.NewRecorder()
	app.Handler().ServeHTTP(created, create)
	var tokenResult struct {
		Data struct {
			Token   string             `json:"token"`
			Details store.UserAPIToken `json:"details"`
		} `json:"data"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &tokenResult); err != nil || created.Code != http.StatusCreated || tokenResult.Data.Details.ID < 1 {
		t.Fatalf("API token creation returned %d with details %+v: %s (%v)", created.Code, tokenResult.Data.Details, created.Body.String(), err)
	}
	tokenPath := "/api/v1/users/tokens/" + strconv.FormatInt(tokenResult.Data.Details.ID, 10)
	rotate := negotiatedTestRequest(http.MethodPost, tokenPath+"/rotate", nil)
	rotate.Header.Set("Authorization", "Bearer "+result.Data.Token)
	rotated := httptest.NewRecorder()
	app.Handler().ServeHTTP(rotated, rotate)
	var rotatedResult struct {
		OK   bool `json:"ok"`
		Data struct {
			ID    int64  `json:"id"`
			Token string `json:"token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rotated.Body.Bytes(), &rotatedResult); err != nil || rotated.Code != http.StatusOK || !rotatedResult.OK || rotatedResult.Data.ID != tokenResult.Data.Details.ID || !strings.HasPrefix(rotatedResult.Data.Token, userTokenPrefix) {
		t.Fatalf("API token rotation returned %d: %s (%v)", rotated.Code, rotated.Body.String(), err)
	}
	if token, err := database.UserAPITokenByHash(context.Background(), service.HashToken(tokenResult.Data.Token), time.Now()); err == nil {
		t.Fatalf("old API token remained valid after rotation: %+v", token)
	}
	rotatedToken, err := database.UserAPITokenByHash(context.Background(), service.HashToken(rotatedResult.Data.Token), time.Now())
	if err != nil || rotatedToken.ID != tokenResult.Data.Details.ID || rotatedToken.Scope != tokenResult.Data.Details.Scope {
		t.Fatalf("rotated token did not preserve token identity and scope: %+v, %v", rotatedToken, err)
	}
	detail := negotiatedTestRequest(http.MethodGet, tokenPath, nil)
	detail.Header.Set("Authorization", "Bearer "+result.Data.Token)
	detailResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(detailResponse, detail)
	var tokenDetails struct {
		Data store.UserAPIToken `json:"data"`
	}
	if err := json.Unmarshal(detailResponse.Body.Bytes(), &tokenDetails); err != nil || detailResponse.Code != http.StatusOK || tokenDetails.Data.ID != tokenResult.Data.Details.ID || tokenDetails.Data.TokenHash != "" || strings.Contains(detailResponse.Body.String(), "token_hash") {
		t.Fatalf("API token detail returned %d with details %+v: %s (%v)", detailResponse.Code, tokenDetails.Data, detailResponse.Body.String(), err)
	}
	missing := negotiatedTestRequest(http.MethodGet, "/api/v1/users/tokens/999999999", nil)
	missing.Header.Set("Authorization", "Bearer "+result.Data.Token)
	missingResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(missingResponse, missing)
	if missingResponse.Code != http.StatusNotFound {
		t.Fatalf("missing or non-owned API token returned %d: %s", missingResponse.Code, missingResponse.Body.String())
	}
	revoke := negotiatedTestRequest(http.MethodDelete, tokenPath, nil)
	revoke.Header.Set("Authorization", "Bearer "+result.Data.Token)
	revoked := httptest.NewRecorder()
	app.Handler().ServeHTTP(revoked, revoke)
	if revoked.Code != http.StatusOK {
		t.Fatalf("revoke created API token returned %d: %s", revoked.Code, revoked.Body.String())
	}
}
