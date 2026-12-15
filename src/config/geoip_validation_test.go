package config

import "testing"

func TestValidateGeoIPSettingsChecksCountryCodesAndPresetNames(t *testing.T) {
	if err := ValidateGeoIPSettings(GeoIPConfig{DenyCountries: []string{"US", "CA"}, Presets: map[string][]string{"North_America": {"US", "CA"}}}); err != nil {
		t.Fatalf("valid GeoIP settings rejected: %v", err)
	}
	for _, settings := range []GeoIPConfig{
		{AllowCountries: []string{"us"}},
		{Presets: map[string][]string{"bad name": {"US"}}},
		{Presets: map[string][]string{"Valid": {"USA"}}},
	} {
		if err := ValidateGeoIPSettings(settings); err == nil {
			t.Errorf("invalid GeoIP settings accepted: %+v", settings)
		}
	}
}
