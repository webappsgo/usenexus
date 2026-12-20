package server

import (
	"bytes"
	"encoding/base64"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestAdminAllowlistAndBlocklistPagesRenderAndValidateForms(t *testing.T) {
	app := newPreferenceTestApp(t)
	admin := store.Admin{Username: "network-page-admin", Email: "network-page-admin@example.test", PasswordHash: "unused"}
	if err := app.Store.CreateAdmin(t.Context(), admin); err != nil {
		t.Fatal(err)
	}
	admin, err := app.Store.AdminByUsername(t.Context(), admin.Username)
	if err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	app.ConfigPath = configPath
	sessionToken, csrf := "network-page-session", signedTestCSRF(t, app.Store)
	if err := app.Store.CreateSession(t.Context(), store.Session{TokenHash: service.HashToken(sessionToken), AdminID: admin.ID, CSRFHash: service.HashToken(csrf), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	request := func(method, path string, values url.Values) *httptest.ResponseRecorder {
		body := strings.NewReader("")
		if values != nil {
			body = strings.NewReader(values.Encode())
		}
		req := negotiatedTestRequest(method, path, body)
		req.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
		req.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
		if method == http.MethodPost {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, req)
		return response
	}

	allowlistPath := "/server/administration/security/allowlist"
	allowlistPage := request(http.MethodGet, allowlistPath, nil)
	if allowlistPage.Code != http.StatusOK || !strings.Contains(allowlistPage.Body.String(), `name="csrf_token"`) {
		t.Fatalf("allowlist page returned %d or omitted its form: %s", allowlistPage.Code, allowlistPage.Body.String())
	}
	allowlistCheck := request(http.MethodGet, allowlistPath+"?ip="+url.QueryEscape("203.0.113.8"), nil)
	if allowlistCheck.Code != http.StatusOK || !strings.Contains(allowlistCheck.Body.String(), "not allowlisted") {
		t.Fatalf("allowlist check returned %d: %s", allowlistCheck.Code, allowlistCheck.Body.String())
	}
	allowlistPostCheck := request(http.MethodPost, allowlistPath+"/check", url.Values{"csrf_token": {csrf}, "action": {"check"}, "ip": {"203.0.113.8"}})
	if allowlistPostCheck.Code != http.StatusOK || !strings.Contains(allowlistPostCheck.Body.String(), "not allowlisted") {
		t.Fatalf("POST allowlist check returned %d: %s", allowlistPostCheck.Code, allowlistPostCheck.Body.String())
	}
	allowlistInvalidCheck := request(http.MethodPost, allowlistPath+"/check", url.Values{"csrf_token": {csrf}, "action": {"check"}, "ip": {"not-an-ip"}})
	if allowlistInvalidCheck.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid POST allowlist check returned %d: %s", allowlistInvalidCheck.Code, allowlistInvalidCheck.Body.String())
	}
	allowlistInvalid := request(http.MethodPost, allowlistPath, url.Values{"csrf_token": {csrf}, "cidr": {"not-an-ip"}})
	if allowlistInvalid.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid allowlist entry returned %d: %s", allowlistInvalid.Code, allowlistInvalid.Body.String())
	}
	allowlistAdd := request(http.MethodPost, allowlistPath, url.Values{"csrf_token": {csrf}, "cidr": {"192.0.2.0/24"}, "note": {"monitor network"}})
	if allowlistAdd.Code != http.StatusOK || !strings.Contains(allowlistAdd.Body.String(), "192.0.2.0/24") {
		t.Fatalf("valid allowlist entry returned %d: %s", allowlistAdd.Code, allowlistAdd.Body.String())
	}
	allowlistMatch := request(http.MethodGet, allowlistPath+"?ip="+url.QueryEscape("192.0.2.44"), nil)
	if allowlistMatch.Code != http.StatusOK || !strings.Contains(allowlistMatch.Body.String(), "Allowlisted by 192.0.2.0/24") {
		t.Fatalf("allowlisted IP check returned %d: %s", allowlistMatch.Code, allowlistMatch.Body.String())
	}
	allowlistPostMatch := request(http.MethodPost, allowlistPath+"/check", url.Values{"csrf_token": {csrf}, "action": {"check"}, "ip": {"192.0.2.44"}})
	if allowlistPostMatch.Code != http.StatusOK || !strings.Contains(allowlistPostMatch.Body.String(), "allowlisted by 192.0.2.0/24 (monitor network)") {
		t.Fatalf("POST allowlisted IP check returned %d: %s", allowlistPostMatch.Code, allowlistPostMatch.Body.String())
	}
	allowlistID := base64.RawURLEncoding.EncodeToString([]byte("192.0.2.0/24"))
	allowlistRemove := request(http.MethodPost, allowlistPath+"/"+allowlistID+"/delete", url.Values{"csrf_token": {csrf}})
	if allowlistRemove.Code != http.StatusSeeOther || !strings.Contains(allowlistRemove.Header().Get("Location"), "Trusted+IP+removed") {
		t.Fatalf("allowlist removal returned %d: %s", allowlistRemove.Code, allowlistRemove.Body.String())
	}

	blocklistPath := "/server/administration/network/blocklists"
	blocklistPage := request(http.MethodGet, blocklistPath, nil)
	if blocklistPage.Code != http.StatusOK || !strings.Contains(blocklistPage.Body.String(), "Additional sources") {
		t.Fatalf("blocklist page returned %d or omitted source settings: %s", blocklistPage.Code, blocklistPage.Body.String())
	}
	blocklistInvalid := request(http.MethodPost, blocklistPath, url.Values{"csrf_token": {csrf}, "action": {"reject"}, "sources": {"invalid-source"}})
	if blocklistInvalid.Code != http.StatusUnprocessableEntity || !strings.Contains(blocklistInvalid.Body.String(), "id|type|HTTPS URL|enabled") {
		t.Fatalf("invalid blocklist source returned %d: %s", blocklistInvalid.Code, blocklistInvalid.Body.String())
	}

	brandingPath := "/server/administration/branding"
	brandingPage := request(http.MethodGet, brandingPath, nil)
	if brandingPage.Code != http.StatusOK || !strings.Contains(brandingPage.Body.String(), "Branding and SEO") {
		t.Fatalf("branding page returned %d: %s", brandingPage.Code, brandingPage.Body.String())
	}
	seoPage := request(http.MethodGet, "/server/administration/seo", nil)
	if seoPage.Code != http.StatusOK || !strings.Contains(seoPage.Body.String(), "Google Search Console code") {
		t.Fatalf("SEO page returned %d or omitted verification settings: %s", seoPage.Code, seoPage.Body.String())
	}
	var multipartBody bytes.Buffer
	multipartWriter := multipart.NewWriter(&multipartBody)
	if err := multipartWriter.WriteField("csrf_token", csrf); err != nil {
		t.Fatal(err)
	}
	if err := multipartWriter.WriteField("meta_tags", "invalid-meta-tag"); err != nil {
		t.Fatal(err)
	}
	if err := multipartWriter.Close(); err != nil {
		t.Fatal(err)
	}
	brandingPost := negotiatedTestRequest(http.MethodPost, brandingPath, &multipartBody)
	brandingPost.Header.Set("Content-Type", multipartWriter.FormDataContentType())
	brandingPost.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
	brandingPost.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
	brandingInvalid := httptest.NewRecorder()
	app.Handler().ServeHTTP(brandingInvalid, brandingPost)
	if brandingInvalid.Code != http.StatusUnprocessableEntity || !strings.Contains(brandingInvalid.Body.String(), "name=value") {
		t.Fatalf("invalid branding meta tag returned %d: %s", brandingInvalid.Code, brandingInvalid.Body.String())
	}
}
