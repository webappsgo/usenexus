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

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestAdminNotificationCenterAndCSRFProtectedActions(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close test store: %v", err)
		}
	})
	if err := database.CreateAdmin(ctx, store.Admin{Username: "notice-admin", Email: "notice@example.test", PasswordHash: "unused"}); err != nil {
		t.Fatal(err)
	}
	admin, err := database.AdminByUsername(ctx, "notice-admin")
	if err != nil {
		t.Fatal(err)
	}
	first, err := database.CreateAdminNotification(ctx, admin.ID, store.NotificationInput{Type: "warning", Title: "Certificate expiring", Message: "Renew the certificate.", Link: "/server/administration/ssl"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateAdminNotification(ctx, "999999", store.NotificationInput{Type: "success", Title: "Private record", Message: "Belongs to a different administrator."}); err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	login := httptest.NewRecorder()
	if err := app.startSession(login, negotiatedTestRequest(http.MethodPost, "/", nil), admin); err != nil {
		t.Fatal(err)
	}
	var sessionCookie, csrfCookie *http.Cookie
	for _, cookie := range login.Result().Cookies() {
		switch cookie.Name {
		case app.adminSessionCookieName():
			sessionCookie = cookie
		case "usenexus_csrf":
			csrfCookie = cookie
		}
	}
	if sessionCookie == nil || csrfCookie == nil {
		t.Fatal("administrator session cookies were not created")
	}
	call := func(method, path string, form url.Values) *httptest.ResponseRecorder {
		var body io.Reader
		if form != nil {
			body = strings.NewReader(form.Encode())
		}
		request := negotiatedTestRequest(method, path, body)
		request.AddCookie(sessionCookie)
		request.AddCookie(csrfCookie)
		if form != nil {
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		return response
	}
	base := "/server/" + app.Config.Server.AdminPath + "/" + admin.Username + "/notifications"
	if response := call(http.MethodGet, base, nil); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), first.Title) || strings.Contains(response.Body.String(), "Private record") {
		t.Fatalf("notification center status=%d body=%s", response.Code, response.Body.String())
	}
	form := url.Values{"csrf_token": {csrfCookie.Value}}
	if response := call(http.MethodPost, base+"/"+first.ID+"/read", form); response.Code != http.StatusSeeOther {
		t.Fatalf("mark notification read status=%d body=%s", response.Code, response.Body.String())
	}
	unread, err := database.ListAdminNotifications(ctx, admin.ID, true)
	if err != nil || len(unread) != 0 {
		t.Fatalf("unread notifications after read = %+v, %v", unread, err)
	}
	if response := call(http.MethodGet, base+"?confirm_clear=true", nil); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `<dialog open`) {
		t.Fatalf("clear confirmation status=%d body=%s", response.Code, response.Body.String())
	}
	if response := call(http.MethodPost, base+"/clear", form); response.Code != http.StatusSeeOther {
		t.Fatalf("clear notifications status=%d body=%s", response.Code, response.Body.String())
	}
	remaining, err := database.ListAdminNotifications(ctx, admin.ID, false)
	if err != nil || len(remaining) != 0 {
		t.Fatalf("notifications after clear = %+v, %v", remaining, err)
	}
	other, err := database.ListAdminNotifications(ctx, "999999", false)
	if err != nil || len(other) != 1 || other[0].Title != "Private record" {
		t.Fatalf("another administrator's notifications = %+v, %v", other, err)
	}
}
