package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func newPreferenceTestApp(t *testing.T) *App {
	t.Helper()
	if _, configured := os.LookupEnv("DOMAIN"); !configured {
		t.Setenv("DOMAIN", "example.com,auth.example.com,www.example.com,news.example.org,www.example.org")
	}
	database, err := store.Open(context.Background(), "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	return New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
}

func preferenceTestCSRFCookie(t *testing.T, app *App) *http.Cookie {
	t.Helper()
	response := httptest.NewRecorder()
	token := app.issueCSRFToken(response, httptest.NewRequest(http.MethodGet, "/server/preferences", nil))
	return &http.Cookie{Name: csrfCookieName, Value: token}
}

func TestPreferencesRequireAndAcceptCookieConsent(t *testing.T) {
	app := newPreferenceTestApp(t)
	get := negotiatedTestRequest(http.MethodGet, "/server/preferences", nil)
	getResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(getResponse, get)
	if getResponse.Code != http.StatusOK || !strings.Contains(getResponse.Body.String(), `name="theme"`) {
		t.Fatalf("preferences GET returned %d or omitted controls", getResponse.Code)
	}
	if strings.Contains(getResponse.Body.String(), `class="theme-toggle-form"`) {
		t.Fatal("preferences page rendered the shared header theme toggle")
	}
	var csrf *http.Cookie
	for _, cookie := range getResponse.Result().Cookies() {
		if cookie.Name == "csrf_token" {
			csrf = cookie
		}
	}
	if csrf == nil || csrf.Value == "" {
		t.Fatal("preferences page did not issue a CSRF cookie")
	}

	form := url.Values{
		"csrf_token":          {csrf.Value},
		"consent_form":        {"1"},
		"consent_preferences": {"true"},
		"theme":               {"light"},
		"lang":                {"fr-CA"},
	}
	post := negotiatedTestRequest(http.MethodPost, "/server/preferences", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(csrf)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, post)
	if response.Code != http.StatusSeeOther || response.Body.Len() != 0 {
		t.Fatalf("preferences POST returned %d with body %q", response.Code, response.Body.String())
	}
	cookies := response.Result().Cookies()
	values := map[string]string{}
	for _, cookie := range cookies {
		values[cookie.Name] = cookie.Value
	}
	if values["theme"] != "light" || values["lang"] != "fr" || values["cookie_consent"] == "" {
		t.Fatalf("preferences were not applied and consent recorded: %#v", values)
	}
}

func TestCookieConsentActionPersistsChoiceAndWithdrawsCookies(t *testing.T) {
	t.Setenv("DOMAIN", "example.com")
	app := newPreferenceTestApp(t)
	csrf := preferenceTestCSRFCookie(t, app)
	consentJSON, _ := json.Marshal(cookieConsent{Essential: true, Preferences: true, Analytics: true})
	request := negotiatedTestRequest(http.MethodPost, "/server/consent", strings.NewReader(url.Values{"csrf_token": {csrf.Value}, "choice": {"decline"}}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Referer", "http://example.com/groups")
	request.Host = "example.com"
	request.AddCookie(csrf)
	request.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(string(consentJSON))})
	request.AddCookie(&http.Cookie{Name: "theme", Value: "dark"})
	request.AddCookie(&http.Cookie{Name: "usenexus_pref_density", Value: "compact"})
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/groups" || response.Header().Get("Clear-Site-Data") != `"cache", "storage"` {
		t.Fatalf("consent decline response = %d, location %q, clear-site-data %q", response.Code, response.Header().Get("Location"), response.Header().Get("Clear-Site-Data"))
	}
	cookies := response.Result().Cookies()
	var saved cookieConsent
	var themeExpired, preferenceExpired bool
	for _, cookie := range cookies {
		switch cookie.Name {
		case "cookie_consent":
			decoded, err := url.PathUnescape(cookie.Value)
			if err != nil || json.Unmarshal([]byte(decoded), &saved) != nil {
				t.Fatalf("invalid saved consent cookie %q", cookie.Value)
			}
		case "theme":
			themeExpired = cookie.MaxAge < 0
		case "usenexus_pref_density":
			preferenceExpired = cookie.MaxAge < 0
		}
	}
	if !saved.Essential || saved.Preferences || saved.Analytics || !themeExpired || !preferenceExpired {
		t.Fatalf("decline did not persist essential-only consent and expire optional cookies: %+v, theme=%v pref=%v", saved, themeExpired, preferenceExpired)
	}
}

func TestAnnouncementDismissActionValidatesCSRFAndAppendsCookie(t *testing.T) {
	t.Setenv("DOMAIN", "example.com")
	app := newPreferenceTestApp(t)
	csrf := preferenceTestCSRFCookie(t, app)
	form := url.Values{"csrf_token": {csrf.Value}, "id": {"maintenance-2026"}}
	request := negotiatedTestRequest(http.MethodPost, "/server/announcements/dismiss", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Referer", "http://example.com/groups")
	request.Host = "example.com"
	request.AddCookie(csrf)
	request.AddCookie(&http.Cookie{Name: "dismissed_announcements", Value: "planned"})
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/groups" {
		t.Fatalf("announcement dismissal returned %d with location %q", response.Code, response.Header().Get("Location"))
	}
	found := false
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "dismissed_announcements" && cookie.Value == "planned,maintenance-2026" && cookie.SameSite == http.SameSiteLaxMode {
			found = true
		}
	}
	if !found {
		t.Fatalf("dismissal cookie missing or malformed: %#v", response.Result().Cookies())
	}
}

func TestConsentBannerRendersAfterSkipLinksWithoutJavaScript(t *testing.T) {
	app := newPreferenceTestApp(t)
	request := negotiatedTestRequest(http.MethodGet, "/server/about", nil)
	response := httptest.NewRecorder()
	writeInfoPage(response, request, infoPageData{Title: "About"}, app)
	body := response.Body.String()
	skip := strings.Index(body, `href="#navigation"`)
	banner := strings.Index(body, `id="cookie-consent"`)
	navigation := strings.Index(body, `id="nav-toggle"`)
	if response.Code != http.StatusOK || skip < 0 || banner < skip || navigation < banner {
		t.Fatalf("server rendered consent banner in the wrong position: status=%d skip=%d banner=%d navigation=%d", response.Code, skip, banner, navigation)
	}
	if !strings.Contains(body, `action="/server/consent"`) || !strings.Contains(body, `name="csrf_token"`) || !strings.Contains(body, `name="choice" value="accept"`) || !strings.Contains(body, `name="choice" value="decline"`) {
		t.Fatalf("consent banner omitted its no-JavaScript CSRF forms: %s", body)
	}
	if cookie := findCookie(t, response.Result().Cookies(), "csrf_token"); cookie == nil || cookie.Value == "" {
		t.Fatal("consent page did not issue the CSRF cookie")
	}

	consent, _ := json.Marshal(cookieConsent{Essential: true, Timestamp: time.Now().Unix()})
	acceptedRequest := negotiatedTestRequest(http.MethodGet, "/server/about", nil)
	acceptedRequest.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(string(consent))})
	acceptedResponse := httptest.NewRecorder()
	writeInfoPage(acceptedResponse, acceptedRequest, infoPageData{Title: "About"}, app)
	if strings.Contains(acceptedResponse.Body.String(), `id="cookie-consent"`) {
		t.Fatal("valid essential-only consent did not suppress the banner")
	}
	preferencesRequest := negotiatedTestRequest(http.MethodGet, "/server/preferences", nil)
	preferencesResponse := httptest.NewRecorder()
	writeInfoPage(preferencesResponse, preferencesRequest, infoPageData{Title: "Preferences"}, app)
	if strings.Contains(preferencesResponse.Body.String(), `id="cookie-consent"`) {
		t.Fatal("preferences page rendered its own consent banner")
	}
}

func TestConsentBannerEscapesConfiguredContentAndRejectsUnsafePolicyURLs(t *testing.T) {
	app := newPreferenceTestApp(t)
	app.UpdateConfig(func(cfg *config.Config) {
		cfg.Server.Privacy.Consent.Message = `<script>alert("x")</script>`
		cfg.Server.Privacy.Consent.Policy.URL = `javascript:alert(1)`
		cfg.Server.Privacy.Consent.Policy.Text = `<img src=x onerror=alert(1)>`
	})
	response := httptest.NewRecorder()
	writeInfoPage(response, negotiatedTestRequest(http.MethodGet, "/server/about", nil), infoPageData{Title: "About"}, app)
	body := response.Body.String()
	if strings.Contains(body, `<script>alert("x")</script>`) || !strings.Contains(body, `&lt;script&gt;alert(&#34;x&#34;)&lt;/script&gt;`) || strings.Contains(body, `href="javascript:`) || !strings.Contains(body, `href="/server/privacy"`) || !strings.Contains(body, `&lt;img src=x onerror=alert(1)&gt;`) {
		t.Fatalf("consent banner failed to escape its content or reject an unsafe policy URL: %s", body)
	}
}

func TestAnnouncementBannersHonorWindowsDismissalAndEscaping(t *testing.T) {
	app := newPreferenceTestApp(t)
	now := time.Now().UTC()
	app.UpdateConfig(func(cfg *config.Config) {
		cfg.Web.Announcements = config.WebAnnouncementsConfig{Enabled: true, Messages: []config.AnnouncementMessage{
			{ID: "active-info", Type: "info", Title: `<b>Update</b>`, Message: `A & B`, Start: now.Add(-time.Hour).Format(time.RFC3339), End: now.Add(time.Hour).Format(time.RFC3339), Dismissible: true},
			{ID: "future-warning", Type: "warning", Title: "Future", Message: "Not active yet", Start: now.Add(time.Hour).Format(time.RFC3339)},
			{ID: "expired-error", Type: "error", Title: "Expired", Message: "No longer active", End: now.Add(-time.Second).Format(time.RFC3339)},
		}}
	})
	request := negotiatedTestRequest(http.MethodGet, "/server/about", nil)
	response := httptest.NewRecorder()
	writeInfoPage(response, request, infoPageData{Title: "About"}, app)
	body := response.Body.String()
	if !strings.Contains(body, `class="site-banner site-banner-info" role="status"`) || !strings.Contains(body, `&lt;b&gt;Update&lt;/b&gt;`) || !strings.Contains(body, `A &amp; B`) || !strings.Contains(body, `action="/server/announcements/dismiss"`) {
		t.Fatalf("active announcement banner was missing expected escaped and dismissible markup: %s", body)
	}
	for _, inactive := range []string{"future-warning", "expired-error"} {
		if strings.Contains(body, inactive) {
			t.Errorf("inactive announcement %q was rendered: %s", inactive, body)
		}
	}

	dismissed := negotiatedTestRequest(http.MethodGet, "/server/about", nil)
	dismissed.AddCookie(&http.Cookie{Name: "dismissed_announcements", Value: "active-info"})
	dismissedResponse := httptest.NewRecorder()
	writeInfoPage(dismissedResponse, dismissed, infoPageData{Title: "About"}, app)
	if strings.Contains(dismissedResponse.Body.String(), `data-announcement-id="active-info"`) {
		t.Fatal("dismissed announcement was rendered")
	}
}

func TestAcceptLanguagePreferenceHonorsQualityValues(t *testing.T) {
	app := newPreferenceTestApp(t)
	tests := []struct {
		header string
		want   string
	}{
		{header: "fr-CA;q=0.4, de;q=0.9, es;q=0.8", want: "de"},
		{header: "fr-CA;q=1.0, es;q=0.9", want: "fr"},
		{header: "es;q=0, fr;q=0.5", want: "fr"},
		{header: "invalid;q=1.2, it;q=0.7", want: "it"},
	}
	for _, test := range tests {
		if got := app.acceptLanguagePreference(test.header); got != test.want {
			t.Errorf("acceptLanguagePreference(%q) = %q, want %q", test.header, got, test.want)
		}
	}
}

func TestPreferencesLanguageOptionsMatchEmbeddedRegistry(t *testing.T) {
	app := newPreferenceTestApp(t)
	request := negotiatedTestRequest(http.MethodGet, "/server/preferences", nil)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	body := response.Body.String()
	if response.Code != http.StatusOK {
		t.Fatalf("preferences GET returned %d", response.Code)
	}
	automatic := strings.Index(body, `<option value="" lang="en" dir="ltr" selected>Automatic (English)</option>`)
	italian := strings.Index(body, `<option value="it" lang="it" dir="ltr">Italiano</option>`)
	chinese := strings.Index(body, `<option value="zh" lang="zh" dir="ltr">中文</option>`)
	japanese := strings.Index(body, `<option value="ja" lang="ja" dir="ltr">日本語</option>`)
	if automatic < 0 || italian < 0 || chinese < 0 || japanese < 0 || automatic > italian {
		t.Fatalf("language selector is missing Automatic first or the embedded Italian locale: %s", body)
	}
	if !strings.Contains(body, `<html lang="en" dir="ltr"`) {
		t.Fatalf("preferences page does not use the configured language and direction: %s", body)
	}
}

func TestPreferencesHubLinksRegisteredPagesOutsideForm(t *testing.T) {
	app := newPreferenceTestApp(t)
	request := negotiatedTestRequest(http.MethodGet, "/server/preferences", nil)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	body := response.Body.String()
	if response.Code != http.StatusOK {
		t.Fatalf("preferences GET returned %d", response.Code)
	}
	link := `<a class="hub-link" href="/server/preferences/sync">`
	if strings.Count(body, link) != 1 {
		t.Fatalf("preferences hub should link its registered sync page exactly once: %s", body)
	}
	formEnd := strings.Index(body, `</form><section class="section-card" aria-labelledby="more-preferences-heading">`)
	if formEnd < 0 || strings.Index(body, link) < formEnd {
		t.Fatal("registered preference links must appear outside the preferences form")
	}
}

func TestPreferencesRespectConfiguredLocalesAndRenderRTL(t *testing.T) {
	app := newPreferenceTestApp(t)
	request := negotiatedTestRequest(http.MethodGet, "/server/preferences?lang=ar", nil)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if !strings.Contains(response.Body.String(), `<html lang="ar" dir="rtl"`) {
		t.Fatalf("Arabic preference page did not render RTL metadata: %s", response.Body.String())
	}

	app.Config.Server.I18N.AvailableLanguages = []string{"en", "es", "fr", "ar", "de", "it"}
	narrowed := httptest.NewRecorder()
	app.preferencesPage(narrowed, negotiatedTestRequest(http.MethodGet, "/server/preferences", nil))
	if strings.Contains(narrowed.Body.String(), `value="zh"`) || strings.Contains(narrowed.Body.String(), `value="ja"`) {
		t.Fatalf("language selector ignored configured locale availability: %s", narrowed.Body.String())
	}
	locale := httptest.NewRecorder()
	app.localeJSON(locale, negotiatedTestRequest(http.MethodGet, "/locales/zh.json", nil))
	if locale.Code != http.StatusNotFound {
		t.Fatalf("disabled embedded locale returned status %d", locale.Code)
	}
}

func TestAutomaticLanguageSelectionClearsExplicitLanguageCookie(t *testing.T) {
	app := newPreferenceTestApp(t)
	consentJSON, err := json.Marshal(cookieConsent{Essential: true, Preferences: true})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/server/preferences", nil)
	request.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(string(consentJSON))})
	request.AddCookie(&http.Cookie{Name: "lang", Value: "fr"})
	response := httptest.NewRecorder()
	result := app.applyPreferences(response, request, url.Values{"lang": {""}}, true)
	if result.ConsentRequired || len(result.Applied) != 1 || result.Applied[0] != "lang" {
		t.Fatalf("automatic language selection was not applied: %#v", result)
	}
	cleared := false
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "lang" && cookie.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Fatal("automatic language selection did not clear the explicit language cookie")
	}
}

func TestPreferencesHeaderToggleIsBlockedWithoutConsent(t *testing.T) {
	app := newPreferenceTestApp(t)
	get := negotiatedTestRequest(http.MethodGet, "/", nil)
	getResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(getResponse, get)
	var csrf *http.Cookie
	for _, cookie := range getResponse.Result().Cookies() {
		if cookie.Name == "csrf_token" {
			csrf = cookie
		}
	}
	if csrf == nil {
		t.Fatal("home page did not expose a CSRF cookie for its header theme form")
	}
	form := url.Values{"csrf_token": {csrf.Value}, "theme": {"light"}}
	post := negotiatedTestRequest(http.MethodPost, "/server/preferences", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(csrf)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, post)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/?consent_required=1" {
		t.Fatalf("unconsented theme write returned %d to %q", response.Code, response.Header().Get("Location"))
	}
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "theme" {
			t.Fatal("theme cookie was written without consent")
		}
	}
}

func TestPreferenceImportDirectValuesOverrideCode(t *testing.T) {
	app := newPreferenceTestApp(t)
	consentJSON, err := json.Marshal(cookieConsent{Essential: true, Preferences: true})
	if err != nil {
		t.Fatal(err)
	}
	consent := &http.Cookie{Name: "cookie_consent", Value: url.PathEscape(string(consentJSON))}
	request := negotiatedTestRequest(http.MethodGet, "/server/preferences/sync/import?theme=dark&code=bGFuZz1mciZ0aGVtZT1saWdodA", nil)
	request.AddCookie(consent)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/" {
		t.Fatalf("preference import returned %d to %q", response.Code, response.Header().Get("Location"))
	}
	values := map[string]string{}
	for _, cookie := range response.Result().Cookies() {
		values[cookie.Name] = cookie.Value
	}
	if values["theme"] != "dark" || values["lang"] != "fr" {
		t.Fatalf("direct preferences did not override code: %#v", values)
	}
}

func TestPreferenceAPIUsesConsentGateWithoutCSRF(t *testing.T) {
	app := newPreferenceTestApp(t)
	request := negotiatedTestRequest(http.MethodPost, "/api/v1/server/preferences", strings.NewReader(`{"theme":"light"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"consent_required":true`) {
		t.Fatalf("preference API returned %d: %s", response.Code, response.Body.String())
	}
}

func TestFrontendCSRFTokensMustComeFromPostBody(t *testing.T) {
	app := newPreferenceTestApp(t)
	issued := httptest.NewRecorder()
	token := app.issueCSRFToken(issued, httptest.NewRequest(http.MethodGet, "/server/preferences", nil))
	request := httptest.NewRequest(http.MethodPost, "/server/preferences?csrf_token="+url.QueryEscape(token), nil)
	request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: token})
	if app.validPreferenceCSRF(request) {
		t.Fatal("preference CSRF accepted a token supplied only in the URL")
	}
	request = httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader(url.Values{"csrf_token": {token}}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: token})
	if !app.validPreferenceCSRF(request) {
		t.Fatal("preference CSRF rejected a matching token submitted in the form body")
	}

	request = httptest.NewRequest(http.MethodPost, "/users/profile?csrf_token="+url.QueryEscape(token), nil)
	request.AddCookie(&http.Cookie{Name: userCSRFCookie, Value: token})
	if app.validUserCSRF(request) {
		t.Fatal("user CSRF accepted a token supplied only in the URL")
	}
	request = httptest.NewRequest(http.MethodPost, "/users/profile", strings.NewReader(url.Values{"csrf_token": {token}}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: userCSRFCookie, Value: token})
	if !app.validUserCSRF(request) {
		t.Fatal("user CSRF rejected a matching token submitted in the form body")
	}
}

func TestUserPostCSRFRejectsQueryTokenAndAcceptsBody(t *testing.T) {
	app := newPreferenceTestApp(t)
	ctx := context.Background()
	if err := app.Store.CreateUser(ctx, store.User{Username: "csrf-user", Email: "csrf-user@example.test", PasswordHash: "hash", Verified: true}); err != nil {
		t.Fatal(err)
	}
	user, err := app.Store.UserByUsername(ctx, "csrf-user")
	if err != nil {
		t.Fatal(err)
	}
	const sessionToken = "csrf-user-session"
	csrfToken := signedTestCSRF(t, app.Store)
	if err := app.Store.CreateUserSession(ctx, store.UserSession{TokenHash: service.HashToken(sessionToken), CSRFHash: service.HashToken(csrfToken), UserID: user.ID, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/users/profile?csrf_token="+url.QueryEscape(csrfToken), nil)
	request.AddCookie(&http.Cookie{Name: app.userSessionCookieName(), Value: sessionToken})
	request.AddCookie(&http.Cookie{Name: userCSRFCookie, Value: csrfToken})
	if app.userPostCSRF(request) {
		t.Fatal("user POST CSRF accepted a token supplied only in the URL")
	}
	request = httptest.NewRequest(http.MethodPost, "/users/profile", strings.NewReader(url.Values{"csrf_token": {csrfToken}}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: app.userSessionCookieName(), Value: sessionToken})
	request.AddCookie(&http.Cookie{Name: userCSRFCookie, Value: csrfToken})
	if !app.userPostCSRF(request) {
		t.Fatal("user POST CSRF rejected a matching token submitted in the form body")
	}
}
