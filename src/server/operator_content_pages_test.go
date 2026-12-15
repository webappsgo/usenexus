package server

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/config"
)

func TestPublicPagesRenderCanonicalBrandingContent(t *testing.T) {
	app := newPrivacyTestApp(t)
	app.Config.Server.Branding.Content.Header = config.BrandingPageContentConfig{Format: "html", Body: map[string]string{"default": "<span>Operator header</span>"}}
	app.Config.Server.Branding.Content.Footer = config.BrandingPageContentConfig{Format: "html", Body: map[string]string{"default": "<p>Operator footer</p>"}}
	app.Config.Server.Branding.Content.About = config.BrandingPageContentConfig{Format: "md", Body: map[string]string{"default": "# Extra about\n\nOperator text\n\n<script>alert(1)</script>"}}
	app.Config.Server.Branding.Content.Terms = config.BrandingPageContentConfig{Format: "md", Body: map[string]string{"default": "# Custom terms"}}

	about := httptest.NewRecorder()
	app.about(about, httptest.NewRequest("GET", "/server/about", nil))
	if about.Code != 200 || !strings.Contains(about.Body.String(), "Operator header") || !strings.Contains(about.Body.String(), "Operator footer") || !strings.Contains(about.Body.String(), "<h3>Extra about</h3>") || !strings.Contains(about.Body.String(), "Operator text") || strings.Contains(about.Body.String(), "<script>") {
		t.Fatalf("about page did not render sanitized canonical content: status=%d body=%s", about.Code, about.Body.String())
	}
	assertOperatorHeaderAndFooterPlacement(t, about.Body.String())

	preferences := httptest.NewRecorder()
	app.preferencesPage(preferences, httptest.NewRequest("GET", "/server/preferences", nil))
	if preferences.Code != 200 || !strings.Contains(preferences.Body.String(), "Operator header") || !strings.Contains(preferences.Body.String(), "Operator footer") {
		t.Fatalf("preferences page omitted operator branding: status=%d body=%s", preferences.Code, preferences.Body.String())
	}
	assertOperatorHeaderAndFooterPlacement(t, preferences.Body.String())

	health := httptest.NewRecorder()
	writeHealthHTML(app, health, httptest.NewRequest("GET", "/server/healthz", nil), healthResponse{Status: "healthy", Project: healthProject{Name: "usenexus"}, Timestamp: time.Now()})
	if health.Code != 200 || !strings.Contains(health.Body.String(), "Operator header") || !strings.Contains(health.Body.String(), "Operator footer") {
		t.Fatalf("health page omitted operator branding: status=%d body=%s", health.Code, health.Body.String())
	}
	assertOperatorHeaderAndFooterPlacement(t, health.Body.String())

	userForm := httptest.NewRecorder()
	app.userForm(userForm, httptest.NewRequest("GET", "/server/auth/login", nil), userPageData{Title: "Sign in"}, 200)
	if userForm.Code != 200 || !strings.Contains(userForm.Body.String(), "Operator header") || !strings.Contains(userForm.Body.String(), "Operator footer") {
		t.Fatalf("user page omitted operator branding: status=%d body=%s", userForm.Code, userForm.Body.String())
	}
	assertOperatorHeaderAndFooterPlacement(t, userForm.Body.String())
	aboutAPI := httptest.NewRecorder()
	app.aboutJSON(aboutAPI, httptest.NewRequest("GET", "/api/v1/server/about", nil))
	if aboutAPI.Code != 200 || !strings.Contains(aboutAPI.Body.String(), `"content":"# Extra about`) || !strings.Contains(aboutAPI.Body.String(), `"format":"markdown"`) || strings.Contains(aboutAPI.Body.String(), "<h3>") {
		t.Fatalf("about API did not return the source and matching format: status=%d body=%s", aboutAPI.Code, aboutAPI.Body.String())
	}

	terms := httptest.NewRecorder()
	app.terms(terms, httptest.NewRequest("GET", "/server/terms", nil))
	if terms.Code != 200 || !strings.Contains(terms.Body.String(), "<h3>Custom terms</h3>") || strings.Contains(terms.Body.String(), "Default terms") {
		t.Fatalf("terms page did not override built-in content: status=%d body=%s", terms.Code, terms.Body.String())
	}

	termsAPI := httptest.NewRecorder()
	app.termsJSON(termsAPI, httptest.NewRequest("GET", "/api/v1/server/terms", nil))
	if termsAPI.Code != 200 || !strings.Contains(termsAPI.Body.String(), `"content":"# Custom terms"`) || !strings.Contains(termsAPI.Body.String(), `"format":"markdown"`) || strings.Contains(termsAPI.Body.String(), "<h3>") {
		t.Fatalf("terms API did not return the localized source and matching format: status=%d body=%s", termsAPI.Code, termsAPI.Body.String())
	}
}

func assertOperatorHeaderAndFooterPlacement(t *testing.T, body string) {
	t.Helper()
	header := strings.Index(body, `<header class="site-header">`)
	footer := strings.Index(body, `<footer class="site-footer">`)
	headerActions := strings.Index(body, `class="site-header-actions"`)
	operatorHeader := strings.Index(body, "Operator header")
	operatorFooter := strings.Index(body, "Operator footer")
	if header < 0 || footer < 0 {
		t.Fatalf("public page is missing its shared header or footer: %s", body)
	}
	headerEnd := strings.Index(body[header:], "</header>") + header
	footerNav := strings.Index(body[footer:], "<nav") + footer
	if header < 0 || headerActions < header || operatorHeader < headerActions || operatorHeader > headerEnd {
		t.Fatalf("operator header was not inserted after header actions: %s", body)
	}
	if footer < 0 || operatorFooter <= footer || operatorFooter >= footerNav {
		t.Fatalf("operator footer was not inserted before built-in footer rows: %s", body)
	}
}
