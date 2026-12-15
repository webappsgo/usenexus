package graphql

import (
	"strings"
	"testing"

	"github.com/webappsgo/usenexus/src/common/theme"
)

func TestThemeStylesUseSharedPalettesAndAutoMode(t *testing.T) {
	cases := []struct {
		mode, scope, color string
	}{
		{"dark", ".theme-dark", theme.ThemePaletteDark.Background},
		{"light", ".theme-light", theme.ThemePaletteLight.Background},
		{"auto", ".theme-auto", theme.ThemePaletteDark.Background},
	}
	for _, testCase := range cases {
		styles := ThemeStyles(testCase.mode)
		if !strings.Contains(styles, testCase.scope) || !strings.Contains(styles, testCase.color) {
			t.Errorf("ThemeStyles(%q) = %q, want scope %q and palette color %q", testCase.mode, styles, testCase.scope, testCase.color)
		}
	}
	if styles := ThemeStyles("auto"); !strings.Contains(styles, "prefers-color-scheme:light") || !strings.Contains(styles, theme.ThemePaletteLight.Background) {
		t.Errorf("auto styles do not include the shared light palette: %q", styles)
	}
}
