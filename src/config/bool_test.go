package config

import (
	"strings"
	"testing"
)

func TestParseBoolAcceptsEveryDocumentedValue(t *testing.T) {
	for value := range truthyValues {
		if parsed, err := ParseBool(value, false); err != nil || !parsed {
			t.Errorf("ParseBool(%q) = %t, %v; want true, nil", value, parsed, err)
		}
		if parsed, err := ParseBool(strings.ToUpper(value), false); err != nil || !parsed {
			t.Errorf("ParseBool(%q) = %t, %v; want true, nil", strings.ToUpper(value), parsed, err)
		}
	}
	for value := range falsyValues {
		if parsed, err := ParseBool(value, true); err != nil || parsed {
			t.Errorf("ParseBool(%q) = %t, %v; want false, nil", value, parsed, err)
		}
	}
}

func TestParseBoolDefaultsAndRejectsInvalidValues(t *testing.T) {
	for _, test := range []struct {
		value        string
		defaultValue bool
		want         bool
		wantErr      bool
	}{
		{value: "", defaultValue: true, want: true},
		{value: "   ", defaultValue: false, want: false},
		{value: "maybe", defaultValue: true, want: false, wantErr: true},
	} {
		got, err := ParseBool(test.value, test.defaultValue)
		if got != test.want || (err != nil) != test.wantErr {
			t.Errorf("ParseBool(%q, %t) = %t, %v", test.value, test.defaultValue, got, err)
		}
	}
}
