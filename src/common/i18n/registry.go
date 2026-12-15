package i18n

import "strings"

// Language describes an embedded locale and its CLDR cardinal plural forms.
type Language struct {
	Code             string
	Name             string
	NativeName       string
	Direction        string
	PluralCategories []string
}

var languageRegistry = []Language{
	{Code: "en", Name: "English", NativeName: "English", Direction: "ltr", PluralCategories: []string{"one", "other"}},
	{Code: "es", Name: "Spanish", NativeName: "Español", Direction: "ltr", PluralCategories: []string{"one", "other"}},
	{Code: "fr", Name: "French", NativeName: "Français", Direction: "ltr", PluralCategories: []string{"one", "other"}},
	{Code: "de", Name: "German", NativeName: "Deutsch", Direction: "ltr", PluralCategories: []string{"one", "other"}},
	{Code: "it", Name: "Italian", NativeName: "Italiano", Direction: "ltr", PluralCategories: []string{"one", "many", "other"}},
	{Code: "ar", Name: "Arabic", NativeName: "العربية", Direction: "rtl", PluralCategories: []string{"zero", "one", "two", "few", "many", "other"}},
	{Code: "zh", Name: "Chinese", NativeName: "中文", Direction: "ltr", PluralCategories: []string{"other"}},
	{Code: "ja", Name: "Japanese", NativeName: "日本語", Direction: "ltr", PluralCategories: []string{"other"}},
}

// Languages returns the sole registry used to determine the supported locales.
func Languages() []Language {
	result := make([]Language, len(languageRegistry))
	for index, language := range languageRegistry {
		result[index] = language
		result[index].PluralCategories = append([]string(nil), language.PluralCategories...)
	}
	return result
}

// DefaultLanguages returns every locale embedded in this binary.
func DefaultLanguages() []string {
	result := make([]string, len(languageRegistry))
	for index, language := range languageRegistry {
		result[index] = language.Code
	}
	return result
}

// IsSupported reports whether lang names one of the complete embedded locales.
func IsSupported(lang string) bool {
	_, ok := languageFor(lang)
	return ok
}

// NormalizeLanguage returns the canonical supported language or English.
func NormalizeLanguage(lang string) string {
	if language, ok := languageFor(lang); ok {
		return language.Code
	}
	return "en"
}

// Direction returns the locale's writing direction, defaulting to left-to-right.
func Direction(lang string) string {
	language, ok := languageFor(lang)
	if !ok {
		return "ltr"
	}
	return language.Direction
}

func languageFor(lang string) (Language, bool) {
	lang = strings.ToLower(strings.TrimSpace(strings.ReplaceAll(lang, "_", "-")))
	if lang == "" {
		return Language{}, false
	}
	for {
		for _, language := range languageRegistry {
			if lang == language.Code {
				return language, true
			}
		}
		index := strings.LastIndexByte(lang, '-')
		if index < 0 {
			return Language{}, false
		}
		lang = lang[:index]
	}
}
