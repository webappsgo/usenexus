package i18n

import (
	"net/http"
	"strings"

	"golang.org/x/text/language"
)

// LangFromRequest applies the query, cookie, Accept-Language, and English fallback chain.
func LangFromRequest(r *http.Request) string {
	if r == nil {
		return "en"
	}
	if query := r.URL.Query().Get("lang"); query != "" {
		return NormalizeLanguage(query)
	}
	if cookie, err := r.Cookie("lang"); err == nil && cookie.Value != "" {
		if language, ok := languageFor(cookie.Value); ok {
			return language.Code
		}
	}
	return ParseAcceptLanguage(r.Header.Get("Accept-Language"))
}

// ParseAcceptLanguage returns the best embedded language or English.
func ParseAcceptLanguage(value string) string {
	if strings.TrimSpace(value) == "" {
		return "en"
	}
	tags, _, err := language.ParseAcceptLanguage(value)
	if err != nil || len(tags) == 0 {
		return "en"
	}
	for _, tag := range tags {
		if result, ok := languageFor(tag.String()); ok {
			return result.Code
		}
	}
	matcher := language.NewMatcher(registeredTags())
	for _, tag := range tags {
		matched, _, confidence := matcher.Match(tag)
		if confidence >= language.Low {
			if result, ok := languageFor(matched.String()); ok {
				return result.Code
			}
		}
	}
	return "en"
}

func registeredTags() []language.Tag {
	result := make([]language.Tag, len(languageRegistry))
	for index, locale := range languageRegistry {
		result[index] = language.MustParse(locale.Code)
	}
	return result
}
