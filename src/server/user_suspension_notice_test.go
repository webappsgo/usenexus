package server

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestSuspendedUserSeesStateNoticeOnlyAfterValidPassword(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	password := "CorrectHorseBattery9"
	hash, err := service.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CreateUser(ctx, store.User{Username: "suspended-reader", Email: "suspended@example.test", PasswordHash: hash, Verified: true}); err != nil {
		t.Fatal(err)
	}
	user, err := database.UserByUsername(ctx, "suspended-reader")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.SetUserSuspended(ctx, user.ID, true); err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	formPage := httptest.NewRecorder()
	app.Handler().ServeHTTP(formPage, negotiatedTestRequest(http.MethodGet, "/server/auth/login", nil))
	csrfValues := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`).FindAllStringSubmatch(formPage.Body.String(), -1)
	if formPage.Code != http.StatusOK || len(csrfValues) == 0 {
		t.Fatalf("login page returned %d without a CSRF token: %s", formPage.Code, formPage.Body.String())
	}
	csrf := csrfValues[len(csrfValues)-1][1]
	cookie := cookieNamed(t, formPage.Result().Cookies(), userCSRFCookie)
	postLogin := func(secret string) *httptest.ResponseRecorder {
		form := url.Values{"csrf_token": {csrf}, "username": {user.Username}, "password": {secret}}
		request := negotiatedTestRequest(http.MethodPost, "/server/auth/login", strings.NewReader(form.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(cookie)
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		return response
	}
	if response := postLogin("WrongPasswordBattery9"); strings.Contains(response.Body.String(), "Your account is suspended") {
		t.Fatal("suspension status was disclosed for an invalid password")
	}
	response := postLogin(password)
	if response.Code != http.StatusUnauthorized || !strings.Contains(response.Body.String(), "Your account is suspended. Contact a server administrator.") {
		t.Fatalf("valid suspended-user login returned %d without the state notice: %s", response.Code, response.Body.String())
	}
}
