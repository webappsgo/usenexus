package i18n

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDateTimeAndLocaleRegistryHelpers(t *testing.T) {
	instant := time.Date(2026, time.March, 4, 15, 6, 0, 0, time.UTC)
	if got := FormatDateTime(instant, "en", time.UTC); got != "March 04, 2026 at 15:06:00 UTC" {
		t.Fatalf("English date/time = %q", got)
	}
	if got := DefaultLanguages(); len(got) != 8 || got[0] != "en" || got[5] != "ar" || got[6] != "zh" || got[7] != "ja" {
		t.Fatalf("default languages = %#v", got)
	}
	if tags := registeredTags(); len(tags) != 8 {
		t.Fatalf("registered locale tags = %d", len(tags))
	}
	if !contains([]string{"a", "b"}, "b") || contains([]string{"a", "b"}, "c") {
		t.Fatal("contains returned an incorrect match result")
	}
}

func TestLocaleHandlerServesOnlyEmbeddedCatalogs(t *testing.T) {
	request := httptest.NewRequest("GET", "/locales/es.json", nil)
	response := httptest.NewRecorder()
	LocaleHandler(response, request)
	if response.Code != 200 || response.Header().Get("Content-Type") != "application/json; charset=utf-8" || response.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" || !strings.Contains(response.Body.String(), "Español") {
		t.Fatalf("locale response = %d %v %s", response.Code, response.Header(), response.Body.String())
	}
	missing := httptest.NewRecorder()
	LocaleHandler(missing, httptest.NewRequest("GET", "/locales/unsupported.json", nil))
	if missing.Code != 404 {
		t.Fatalf("unsupported locale response = %d", missing.Code)
	}
}
