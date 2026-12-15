package config

import (
	"reflect"
	"testing"
)

func TestI18NDefaultsAndConfigurationValidation(t *testing.T) {
	settings := DefaultI18NConfig()
	want := []string{"en", "es", "fr", "de", "it", "ar", "zh", "ja"}
	if settings.DefaultLanguage != "en" || !reflect.DeepEqual(settings.AvailableLanguages, want) {
		t.Fatalf("i18n defaults = %+v", settings)
	}
	if err := validateI18N(settings); err != nil {
		t.Fatalf("default i18n settings are invalid: %v", err)
	}
	for _, update := range []func(*I18NConfig){
		func(config *I18NConfig) { config.DefaultLanguage = "pt" },
		func(config *I18NConfig) { config.AvailableLanguages = append(config.AvailableLanguages, "pt") },
		func(config *I18NConfig) { config.AvailableLanguages = append(config.AvailableLanguages, "zh") },
		func(config *I18NConfig) {
			config.DefaultLanguage = "zh"
			config.AvailableLanguages = []string{"en", "es", "fr", "ar", "de", "it"}
		},
	} {
		invalid := DefaultI18NConfig()
		update(&invalid)
		if err := validateI18N(invalid); err == nil {
			t.Fatalf("invalid i18n settings were accepted: %+v", invalid)
		}
	}
	minimum := I18NConfig{DefaultLanguage: "en", AvailableLanguages: []string{"en", "es", "fr", "ar", "de", "it"}}
	if err := validateI18N(minimum); err != nil {
		t.Fatalf("AI.md minimum locale set is invalid: %v", err)
	}
}
