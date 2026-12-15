package i18n

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestKeyConsistency(t *testing.T) {
	if err := ValidateLocales(); err != nil {
		t.Fatal(err)
	}
}

func TestLocalesFS(t *testing.T) {
	for _, language := range Languages() {
		data, err := LocaleJSON(language.Code)
		if err != nil {
			t.Fatalf("LocaleJSON(%q): %v", language.Code, err)
		}
		if len(data) == 0 {
			t.Errorf("locale %q is empty", language.Code)
		}
	}
	if _, err := LocaleJSON("unsupported"); err == nil {
		t.Fatal("unsupported locale file was returned")
	}
}

func TestRegistryAndFallback(t *testing.T) {
	if len(Languages()) != 8 {
		t.Fatalf("registry has %d languages, want eight", len(Languages()))
	}
	for _, language := range Languages() {
		if !IsSupported(language.Code) {
			t.Errorf("registry language %q is unsupported", language.Code)
		}
	}
	if !IsSupported("fr-CA") || NormalizeLanguage("fr-CA") != "fr" {
		t.Fatal("regional tags must normalize to their supported base language")
	}
	if !IsSupported("zh") || NormalizeLanguage("zh") != "zh" || !IsSupported("ja") {
		t.Fatal("IDEA-required Chinese and Japanese locales are unavailable")
	}
	if got := Translate("es", "health.title"); got != "Estado del sistema" {
		t.Fatalf("Spanish translation = %q", got)
	}
	if got := Translate("fr", "health.missing"); got != "health.missing" {
		t.Fatalf("missing translation fallback = %q", got)
	}
	if Direction("ar") != "rtl" || Direction("unknown") != "ltr" {
		t.Fatal("writing direction did not follow the registry")
	}
}

func TestTranslateFormatUsesLiteralNamedReplacement(t *testing.T) {
	got := TranslateFormat("es", "errors.validation_failed", map[string]string{"details": "%s {0} <input>"})
	if got != "La validación falló: %s {0} <input>" {
		t.Fatalf("literal replacement = %q", got)
	}
	if got := TranslateFormat("en", "cli.running_in_mode", nil); got != "Running in mode: {app_mode}" {
		t.Fatalf("missing variable should remain visible, got %q", got)
	}
}

func TestTranslatePluralUsesCLDRAndExplicitZero(t *testing.T) {
	for _, test := range []struct {
		lang  string
		count int
		want  string
	}{
		{"en", 1, "1 item"},
		{"en", 2, "2 items"},
		{"fr", 0, "Aucun élément"},
		{"fr", 2, "2 éléments"},
		{"ar", 0, "لا عناصر"},
		{"ar", 2, "عنصران"},
		{"ar", 7, "7 عناصر"},
		{"it", 1_000_000, "1000000 elementi"},
	} {
		if got := TranslatePlural(test.lang, "plurals.items", test.count); got != test.want {
			t.Errorf("TranslatePlural(%q, %d) = %q, want %q", test.lang, test.count, got, test.want)
		}
	}
}

func TestLanguageRequestPriority(t *testing.T) {
	request := httptest.NewRequest("GET", "https://example.test/page?lang=fr-CA", nil)
	request.AddCookie(&http.Cookie{Name: "lang", Value: "de"})
	request.Header.Set("Accept-Language", "es, en;q=0.8")
	if got := LangFromRequest(request); got != "fr" {
		t.Fatalf("query language = %q", got)
	}
	request = httptest.NewRequest("GET", "https://example.test/page", nil)
	request.AddCookie(&http.Cookie{Name: "lang", Value: "not-supported"})
	request.Header.Set("Accept-Language", "zh-CN, fr-CA;q=0.8")
	if got := LangFromRequest(request); got != "zh" {
		t.Fatalf("header language after unsupported cookie = %q", got)
	}
	request = httptest.NewRequest("GET", "https://example.test/page?lang=xx", nil)
	request.Header.Set("Accept-Language", "fr")
	if got := LangFromRequest(request); got != "en" {
		t.Fatalf("unsupported query must force English, got %q", got)
	}
}

func TestLocaleFormatting(t *testing.T) {
	zone := time.FixedZone("UTC+02", 2*60*60)
	instant := time.Date(2024, time.December, 31, 14, 30, 0, 0, time.UTC)
	if got := FormatDate(instant, "de", zone); got != "31.12.2024" {
		t.Fatalf("German date = %q", got)
	}
	if got := FormatTime(instant, "en", zone); got != "4:30 PM" {
		t.Fatalf("English time = %q", got)
	}
	if got := FormatDate(instant, "ar", zone); !strings.ContainsAny(got, "٠١٢٣٤٥٦٧٨٩") {
		t.Fatalf("Arabic date lacks Arabic-Indic digits: %q", got)
	}
	if got := FormatNumber(1234.5, "de"); !strings.Contains(got, ",") {
		t.Fatalf("German number lacks decimal comma: %q", got)
	}
	if got := FormatPercent(0.455, "en"); !strings.Contains(got, "%") {
		t.Fatalf("formatted percent lacks percent sign: %q", got)
	}
	if got := FormatCurrency(1234.5, "EUR", "fr"); !strings.Contains(got, "€") {
		t.Fatalf("formatted currency lacks localized symbol: %q", got)
	}
}
