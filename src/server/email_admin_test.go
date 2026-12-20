package server

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

type configuredTestEmailSender struct{}

func (configuredTestEmailSender) Configured() bool                                 { return true }
func (configuredTestEmailSender) Test(context.Context) error                       { return nil }
func (configuredTestEmailSender) Send(context.Context, service.EmailMessage) error { return nil }

type emailTemplateCaptureSender struct{ message service.EmailMessage }

func (s *emailTemplateCaptureSender) Configured() bool           { return true }
func (s *emailTemplateCaptureSender) Test(context.Context) error { return nil }
func (s *emailTemplateCaptureSender) Send(_ context.Context, message service.EmailMessage) error {
	s.message = message
	return nil
}

func TestAdminEmailTemplateAPIRequiresBearerAndSupportsUpdatePreviewReset(t *testing.T) {
	t.Setenv("DOMAIN", "example.com")
	database, err := store.Open(context.Background(), "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := database.CreateAdmin(context.Background(), store.Admin{Username: "mail-admin", Email: "admin@example.test", PasswordHash: "unused"}); err != nil {
		t.Fatal(err)
	}
	admin, err := database.AdminByUsername(context.Background(), "mail-admin")
	if err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	app.SetEmailTemplateDir(t.TempDir())
	app.operatorToken = "adm_email-template-test-token"
	sender := &emailTemplateCaptureSender{}
	app.EmailSender = sender
	endpoint := "/api/v1/server/administration/email/templates"
	unauthorized := httptest.NewRecorder()
	app.Handler().ServeHTTP(unauthorized, negotiatedTestRequest(http.MethodGet, endpoint, nil))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthorized list returned %d", unauthorized.Code)
	}
	cookies := httptest.NewRecorder()
	if err := app.startSession(cookies, negotiatedTestRequest(http.MethodPost, "/", nil), admin); err != nil {
		t.Fatal(err)
	}
	var sessionCookie, csrfCookie *http.Cookie
	for _, cookie := range cookies.Result().Cookies() {
		if cookie.Name == "admin_session" {
			sessionCookie = cookie
		}
		if cookie.Name == csrfCookieName {
			csrfCookie = cookie
		}
	}
	if sessionCookie == nil || csrfCookie == nil {
		t.Fatal("administrator session cookies were not created")
	}
	cookieOnly := negotiatedTestRequest(http.MethodGet, endpoint, nil)
	cookieOnly.AddCookie(sessionCookie)
	cookieOnlyResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(cookieOnlyResponse, cookieOnly)
	if cookieOnlyResponse.Code != http.StatusUnauthorized {
		t.Fatalf("session cookie alone authorized the email API: %d", cookieOnlyResponse.Code)
	}
	call := func(method, path, body string) *httptest.ResponseRecorder {
		request := negotiatedTestRequest(method, path, strings.NewReader(body))
		if method != http.MethodGet {
			request.Header.Set("Content-Type", "application/json")
		}
		request.Header.Set("Authorization", "Bearer "+app.operatorToken)
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		return response
	}
	if response := call(http.MethodGet, endpoint, ""); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "password_reset") {
		t.Fatalf("template list returned %d: %s", response.Code, response.Body.String())
	}
	custom := `{"subject":"{app_name} Custom reset","body":"{app_name}: Custom {recipient_email} at {fqdn}: {reset_link}"}`
	if response := call(http.MethodPut, endpoint+"/password_reset", custom); response.Code != http.StatusOK {
		t.Fatalf("template update returned %d: %s", response.Code, response.Body.String())
	}
	read := call(http.MethodGet, endpoint+"/password_reset", "")
	if read.Code != http.StatusOK || !strings.Contains(read.Body.String(), `"subject":"{app_name} Custom reset"`) || !strings.Contains(read.Body.String(), `"body":"{app_name}: Custom {recipient_email} at {fqdn}: {reset_link}`) {
		t.Fatalf("template GET did not return separate subject and body fields: %d: %s", read.Code, read.Body.String())
	}
	preview := `{"subject":"{app_name} Preview","body":"{app_name} {recipient_email} {fqdn} {reset_link}"}`
	if response := call(http.MethodPost, endpoint+"/password_reset/preview", preview); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "preview@example.test") {
		t.Fatalf("template preview returned %d: %s", response.Code, response.Body.String())
	}
	testPayload := `{"to":"admin@example.test","subject":"{app_name} Unsaved subject","body":"{app_name} unsaved body for {recipient_email} at {fqdn}: {reset_link}"}`
	if response := call(http.MethodPost, endpoint+"/password_reset/test", testPayload); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"sent_to":"admin@example.test"`) || !strings.Contains(response.Body.String(), `"subject":"[TEST] usenexus Unsaved subject"`) {
		status, subject, sendErr := app.sendAdminEmailTemplateTest(negotiatedTestRequest(http.MethodPost, "/", nil), admin, "password_reset", "admin@example.test", "{app_name} Unsaved subject", "{app_name} unsaved body for {recipient_email} at {fqdn}: {reset_link}")
		t.Fatalf("template test returned %d: %s; direct sender status=%d subject=%q error=%v", response.Code, response.Body.String(), status, subject, sendErr)
	}
	if sender.message.To != "admin@example.test" || sender.message.Subject != "[TEST] usenexus Unsaved subject" || !strings.Contains(sender.message.Text, "admin@example.test") {
		t.Fatalf("template test message = %+v", sender.message)
	}
	if response := call(http.MethodPost, endpoint+"/password_reset/reset", "{}"); response.Code != http.StatusOK || strings.Contains(response.Body.String(), `"custom":true`) {
		t.Fatalf("template reset returned %d: %s", response.Code, response.Body.String())
	}
}

func TestAdminEmailSettingsAPIReadsAndSavesRedactedSettings(t *testing.T) {
	clearSMTPEnvironment(t)
	database, err := store.Open(context.Background(), "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	app.SetSMTPConfigPath(configPath)
	app.operatorToken = "adm_email-settings-test-token"
	app.Config.Server.Notifications.Email.SMTP.Password = "smtp-secret"
	call := func(method, path, body string) *httptest.ResponseRecorder {
		request := negotiatedTestRequest(method, path, strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Authorization", "Bearer "+app.operatorToken)
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		return response
	}
	endpoint := "/api/v1/server/administration/email"
	if response := call(http.MethodGet, endpoint, ""); response.Code != http.StatusOK || strings.Contains(response.Body.String(), "smtp-secret") {
		t.Fatalf("settings GET returned %d or leaked password: %s", response.Code, response.Body.String())
	}
	patch := `{"smtp":{"host":"","port":587,"tls":"auto"},"from":{"name":"usenexus","email":"no-reply@example.test"}}`
	if response := call(http.MethodPatch, endpoint, patch); response.Code != http.StatusOK || strings.Contains(response.Body.String(), "smtp-secret") {
		t.Fatalf("settings PATCH returned %d or leaked password: %s", response.Code, response.Body.String())
	}
	if response := call(http.MethodPost, endpoint+"/test", `{"recipient":"admin@example.test"}`); response.Code != http.StatusServiceUnavailable {
		t.Fatalf("test email without SMTP returned %d: %s", response.Code, response.Body.String())
	}
}

func TestAdminEmailTemplatePageSupportsCustomTemplateEditing(t *testing.T) {
	t.Setenv("DOMAIN", "example.com")
	database, err := store.Open(context.Background(), "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := database.CreateAdmin(context.Background(), store.Admin{Username: "mail-admin", Email: "admin@example.test", PasswordHash: "unused"}); err != nil {
		t.Fatal(err)
	}
	admin, err := database.AdminByUsername(context.Background(), "mail-admin")
	if err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	app.SetEmailTemplateDir(t.TempDir())
	app.operatorToken = "adm_email-page-api-test-token"
	sender := &emailTemplateCaptureSender{}
	app.EmailSender = sender
	unauthorized := httptest.NewRecorder()
	app.Handler().ServeHTTP(unauthorized, negotiatedTestRequest(http.MethodGet, "/server/administration/email/templates", nil))
	if unauthorized.Code != http.StatusSeeOther {
		t.Fatalf("unauthenticated page returned %d", unauthorized.Code)
	}
	cookies := httptest.NewRecorder()
	if err := app.startSession(cookies, negotiatedTestRequest(http.MethodPost, "/", nil), admin); err != nil {
		t.Fatal(err)
	}
	var sessionCookie, csrfCookie *http.Cookie
	for _, cookie := range cookies.Result().Cookies() {
		if cookie.Name == "admin_session" {
			sessionCookie = cookie
		}
		if cookie.Name == csrfCookieName {
			csrfCookie = cookie
		}
	}
	if sessionCookie == nil || csrfCookie == nil {
		t.Fatal("administrator session cookies were not created")
	}
	detail := negotiatedTestRequest(http.MethodGet, "/server/administration/email/templates/password_reset", nil)
	detail.AddCookie(sessionCookie)
	detailResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(detailResponse, detail)
	detailBody := detailResponse.Body.String()
	if detailResponse.Code != http.StatusOK || !strings.Contains(detailBody, "Edit password_reset") || !strings.Contains(detailBody, `<div class="form-group"><label for="template-subject">`) || !strings.Contains(detailBody, `<div class="form-group"><label for="template-body">`) || !strings.Contains(detailBody, `name="subject"`) || !strings.Contains(detailBody, `name="body"`) || !strings.Contains(detailBody, "/email/templates/password_reset/preview") || !strings.Contains(detailBody, "/email/templates/password_reset/reset") || !strings.Contains(detailBody, `class="btn btn-secondary btn-sm email-template-variable" data-variable="recipient_email"`) || !strings.Contains(detailBody, "variable-suggestions") || !strings.Contains(detailBody, "email-template-variables") || !strings.Contains(detailBody, "email-template-highlighting") || !strings.Contains(detailBody, "live-email-preview") {
		t.Fatalf("email template detail page returned %d: %s", detailResponse.Code, detailResponse.Body.String())
	}
	if !strings.Contains(detailBody, `class="stack" method="post" action="/server/administration/email/templates/password_reset/test"`) || !strings.Contains(detailBody, `class="btn btn-primary" type="submit">Send test email`) || !strings.Contains(detailBody, "Send test email") || !strings.Contains(detailBody, "/server/administration/email/templates/password_reset/test") {
		t.Fatal("email template detail page is missing its server-rendered test-email form")
	}
	previewForm := url.Values{"csrf_token": {csrfCookie.Value}, "subject": {"{app_name} Unpublished preview"}, "body": {"{app_name} {recipient_email} {fqdn} {reset_link}"}}
	previewRequest := negotiatedTestRequest(http.MethodPost, "/server/administration/email/templates/password_reset/preview", strings.NewReader(previewForm.Encode()))
	previewRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	previewRequest.AddCookie(sessionCookie)
	previewRequest.AddCookie(csrfCookie)
	previewResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(previewResponse, previewRequest)
	if previewResponse.Code != http.StatusOK || !strings.Contains(previewResponse.Body.String(), "usenexus Unpublished preview") {
		t.Fatalf("email template preview form returned %d: %s", previewResponse.Code, previewResponse.Body.String())
	}
	testForm := url.Values{"csrf_token": {csrfCookie.Value}, "to": {admin.Email}, "subject": {"{app_name} Preview subject"}, "body": {"{app_name} preview body for {recipient_email} at {fqdn}: {reset_link}"}}
	testRequest := negotiatedTestRequest(http.MethodPost, "/server/administration/email/templates/password_reset/test", strings.NewReader(testForm.Encode()))
	testRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	testRequest.AddCookie(sessionCookie)
	testRequest.AddCookie(csrfCookie)
	testResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(testResponse, testRequest)
	if testResponse.Code != http.StatusSeeOther || sender.message.To != admin.Email || sender.message.Subject != "[TEST] usenexus Preview subject" {
		t.Fatalf("server-rendered template test = %d %s message=%+v", testResponse.Code, testResponse.Header().Get("Location"), sender.message)
	}
	location := testResponse.Header().Get("Location")
	if strings.Contains(location, "@") || strings.Contains(location, "Preview subject") {
		t.Fatalf("template test redirect exposed recipient or subject: %q", location)
	}
	toastRequest := negotiatedTestRequest(http.MethodGet, location, nil)
	toastRequest.AddCookie(sessionCookie)
	toastResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(toastResponse, toastRequest)
	if toastResponse.Code != http.StatusOK || !strings.Contains(toastResponse.Body.String(), "admin@example.test") || !strings.Contains(toastResponse.Body.String(), "password_reset") || !strings.Contains(toastResponse.Body.String(), "[TEST] usenexus Preview subject") {
		t.Fatalf("template test success toast omitted its delivery details: %d %s", toastResponse.Code, toastResponse.Body.String())
	}
	secondToast := httptest.NewRecorder()
	app.Handler().ServeHTTP(secondToast, toastRequest)
	if strings.Contains(secondToast.Body.String(), "[TEST] usenexus Preview subject") {
		t.Fatal("template test success toast was reusable")
	}
	if _, custom, err := (emailTemplates{directory: app.EmailTemplateDir}).content("password_reset"); err != nil || custom {
		t.Fatalf("preview unexpectedly changed template state: custom=%v error=%v", custom, err)
	}
	form := url.Values{
		"csrf_token": {csrfCookie.Value},
		"subject":    {"{app_name} Custom reset"},
		"body":       {"{app_name} {recipient_email} {fqdn} {reset_link}"},
	}
	request := negotiatedTestRequest(http.MethodPost, "/server/administration/email/templates/password_reset", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(sessionCookie)
	request.AddCookie(csrfCookie)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Template saved") {
		t.Fatalf("admin template page save returned %d: %s", response.Code, response.Body.String())
	}
	content, custom, err := (emailTemplates{directory: app.EmailTemplateDir}).content("password_reset")
	if err != nil || !custom || !strings.Contains(string(content), "Custom reset") {
		t.Fatalf("admin page did not persist the custom template: custom=%v error=%v content=%s", custom, err, content)
	}
	reset := func(confirm string) *httptest.ResponseRecorder {
		resetForm := url.Values{"csrf_token": {csrfCookie.Value}, "confirm": {confirm}}
		resetRequest := negotiatedTestRequest(http.MethodPost, "/server/administration/email/templates/password_reset/reset", strings.NewReader(resetForm.Encode()))
		resetRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resetRequest.AddCookie(sessionCookie)
		resetRequest.AddCookie(csrfCookie)
		resetResponse := httptest.NewRecorder()
		app.Handler().ServeHTTP(resetResponse, resetRequest)
		return resetResponse
	}
	if response := reset(""); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Type the template name") {
		t.Fatalf("email template reset without typed confirmation returned %d: %s", response.Code, response.Body.String())
	}
	if _, custom, err := (emailTemplates{directory: app.EmailTemplateDir}).content("password_reset"); err != nil || !custom {
		t.Fatalf("unconfirmed reset changed template state: custom=%v error=%v", custom, err)
	}
	if response := reset("password_reset"); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Template reset to its embedded default") {
		t.Fatalf("confirmed email template reset returned %d: %s", response.Code, response.Body.String())
	}
	if _, custom, err := (emailTemplates{directory: app.EmailTemplateDir}).content("password_reset"); err != nil || custom {
		t.Fatalf("confirmed reset did not restore embedded template: custom=%v error=%v", custom, err)
	}
}

func TestAdminEmailTestAPIDefaultsToNotificationAddressAndMasksIt(t *testing.T) {
	t.Setenv("DOMAIN", "example.com")
	database, err := store.Open(context.Background(), "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := database.CreatePrimaryAdmin(t.Context(), store.Admin{Username: "mail-admin", Email: "admin@example.test", NotificationEmail: "alerts@example.test", PasswordHash: "unused"}); err != nil {
		t.Fatal(err)
	}
	admin, err := database.AdminByUsername(t.Context(), "mail-admin")
	if err != nil {
		t.Fatal(err)
	}
	notificationEmail := "alerts@example.test"
	if err := database.UpdateAdminProfile(t.Context(), admin.ID, store.AdminProfileUpdate{NotificationEmail: &notificationEmail}); err != nil {
		t.Fatal(err)
	}
	const token = "adm_email-test-api-token"
	if err := database.CreateAdminAPIToken(t.Context(), store.AdminAPIToken{AdminID: admin.ID, Name: "email test", TokenHash: service.HashToken(token), TokenPrefix: token[:12], Scope: "global"}); err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	sender := &emailTemplateCaptureSender{}
	app.EmailSender = sender
	request := negotiatedTestRequest(http.MethodPost, "/api/v1/server/administration/email/test", strings.NewReader("{}"))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusAccepted || !strings.Contains(response.Body.String(), "\"queued\":true") || !strings.Contains(response.Body.String(), "\"recipient\":\"a***s@e***.test\"") || strings.Contains(response.Body.String(), "alerts@example.test") {
		t.Fatalf("test email response returned %d: %s", response.Code, response.Body.String())
	}
	if sender.message.To != "alerts@example.test" {
		t.Fatalf("test message recipient = %q, want notification email", sender.message.To)
	}
}
