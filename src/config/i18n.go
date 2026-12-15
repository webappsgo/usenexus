package config

import (
	"errors"
	"fmt"
	"strings"

	"github.com/webappsgo/usenexus/src/common/i18n"
)

var requiredI18NLanguages = []string{"en", "es", "fr", "ar", "de", "it"}

func validateI18N(settings I18NConfig) error {
	defaultLanguage := strings.ToLower(strings.TrimSpace(settings.DefaultLanguage))
	if !i18n.IsSupported(defaultLanguage) {
		return errors.New("server.i18n.default_language must name an embedded language")
	}
	available := make(map[string]bool, len(settings.AvailableLanguages))
	for _, language := range settings.AvailableLanguages {
		language = strings.ToLower(strings.TrimSpace(language))
		if !i18n.IsSupported(language) {
			return fmt.Errorf("server.i18n.available_languages contains unsupported language %q", language)
		}
		if available[language] {
			return fmt.Errorf("server.i18n.available_languages contains duplicate language %q", language)
		}
		available[language] = true
	}
	for _, language := range requiredI18NLanguages {
		if !available[language] {
			return fmt.Errorf("server.i18n.available_languages must include required language %q", language)
		}
	}
	if len(available) < len(requiredI18NLanguages) {
		return fmt.Errorf("server.i18n.available_languages must include at least %d languages", len(requiredI18NLanguages))
	}
	if !available[defaultLanguage] {
		return errors.New("server.i18n.default_language must be included in available_languages")
	}
	return nil
}
