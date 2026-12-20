package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestUserEmailSettingsServerFormsAndAccountEmailVerification(t *testing.T) {
	app := newPreferenceTestApp(t)
	app.Config.Users.Enabled = true
	app.Config.Users.Registration.EmailVerifyTTL = "2h"
	ctx := context.Background()
	passwordHash, err := service.HashPassword("Correct horse battery staple 8!")
	if err != nil {
		t.Fatal(err)
	}
	if err := app.Store.CreateUser(ctx, store.User{Username: "email-settings-user", Email: "old@example.test", PasswordHash: passwordHash, Verified: true}); err != nil {
		t.Fatal(err)
	}
	user, err := app.Store.UserByUsername(ctx, "email-settings-user")
	if err != nil {
		t.Fatal(err)
	}
	sessionToken, csrf := "user-email-session", signedTestCSRF(t, app.Store)
	if err := app.Store.CreateUserSession(ctx, store.UserSession{TokenHash: service.HashToken(sessionToken), CSRFHash: service.HashToken(csrf), UserID: user.ID, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	sender := &organizationInviteEmailSender{}
	app.setEmailSender(sender)
	page := httptest.NewRequest(http.MethodGet, "/users/settings/email", nil)
	page.Header.Set("Accept", "text/html")
	page.AddCookie(&http.Cookie{Name: app.userSessionCookieName(), Value: sessionToken})
	page.AddCookie(&http.Cookie{Name: userCSRFCookie, Value: csrf})
	pageResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(pageResponse, page)
	if pageResponse.Code != http.StatusOK || !strings.Contains(pageResponse.Body.String(), "/users/settings/email/account") || !strings.Contains(pageResponse.Body.String(), "/users/settings/email/notification/remove") {
		t.Fatalf("email settings page returned %d or omitted server-rendered actions: %s", pageResponse.Code, pageResponse.Body.String())
	}
	form := url.Values{"csrf_token": {csrf}, "email": {"new@example.test"}, "current_password": {"Correct horse battery staple 8!"}}
	request := httptest.NewRequest(http.MethodPost, "/users/settings/email/account", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: app.userSessionCookieName(), Value: sessionToken})
	request.AddCookie(&http.Cookie{Name: userCSRFCookie, Value: csrf})
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || sender.message.To != "new@example.test" || !strings.Contains(sender.message.Text, "/server/auth/verify/") {
		t.Fatalf("account email change returned %d or failed to send verification: %s", response.Code, response.Body.String())
	}
	user, err = app.Store.UserByID(ctx, user.ID)
	if err != nil || user.Email != "old@example.test" {
		t.Fatalf("account email changed before verification: %+v, %v", user, err)
	}
	verificationLink := strings.Fields(sender.message.Text)
	verifyURL, err := url.Parse(verificationLink[len(verificationLink)-1])
	if err != nil {
		t.Fatal(err)
	}
	verificationToken := strings.TrimPrefix(verifyURL.Path, "/server/auth/verify/")
	if verificationToken == verifyURL.Path {
		t.Fatalf("verification email link path is unexpected: %q", verifyURL.Path)
	}
	if !app.Store.UserEmailVerificationValid(ctx, service.HashToken(verificationToken), time.Now().Add(time.Hour)) {
		t.Fatal("configured two-hour email verification link was not valid after one hour")
	}
	if app.Store.UserEmailVerificationValid(ctx, service.HashToken(verificationToken), time.Now().Add(3*time.Hour)) {
		t.Fatal("configured two-hour email verification link remained valid after three hours")
	}
	verified := httptest.NewRecorder()
	getVerification := httptest.NewRequest(http.MethodGet, verifyURL.RequestURI(), nil)
	getVerification.Header.Set("Accept", "text/html")
	app.Handler().ServeHTTP(verified, getVerification)
	if verified.Code != http.StatusOK || !strings.Contains(verified.Body.String(), `method="post"`) {
		t.Fatalf("account verification confirmation returned %d: %s", verified.Code, verified.Body.String())
	}
	user, err = app.Store.UserByID(ctx, user.ID)
	if err != nil || user.Email != "old@example.test" || !user.Verified {
		t.Fatalf("GET confirmation changed account email: %+v, %v", user, err)
	}
	var verifyCSRF *http.Cookie
	for _, cookie := range verified.Result().Cookies() {
		if cookie.Name == userCSRFCookie {
			verifyCSRF = cookie
		}
	}
	if verifyCSRF == nil {
		t.Fatal("confirmation page did not issue a CSRF cookie")
	}
	confirmForm := url.Values{"csrf_token": {verifyCSRF.Value}}
	confirm := httptest.NewRequest(http.MethodPost, verifyURL.RequestURI(), strings.NewReader(confirmForm.Encode()))
	confirm.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	confirm.AddCookie(verifyCSRF)
	confirmed := httptest.NewRecorder()
	app.Handler().ServeHTTP(confirmed, confirm)
	if confirmed.Code != http.StatusOK || !strings.Contains(confirmed.Body.String(), "Email verified") {
		t.Fatalf("account verification POST returned %d: %s", confirmed.Code, confirmed.Body.String())
	}
	user, err = app.Store.UserByID(ctx, user.ID)
	if err != nil || user.Email != "new@example.test" || !user.Verified {
		t.Fatalf("account email after verification = %+v, %v", user, err)
	}
}
