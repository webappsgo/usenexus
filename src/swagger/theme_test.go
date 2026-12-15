package swagger

import (
	"strings"
	"testing"

	"github.com/webappsgo/usenexus/src/common/theme"
)

func TestThemeStylesUseSharedPalettesAndDefaultToDark(t *testing.T) {
	tests := []struct {
		name    string
		mode    string
		palette theme.ThemePalette
	}{
		{name: "dark", mode: "dark", palette: theme.ThemePaletteDark},
		{name: "light", mode: "light", palette: theme.ThemePaletteLight},
		{name: "unknown defaults to dark", mode: "unexpected", palette: theme.ThemePaletteDark},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			styles := string(ThemeStyles(test.mode))
			for _, want := range []string{
				test.palette.Background,
				test.palette.Foreground,
				test.palette.SurfaceAlt,
				test.palette.Border,
				test.palette.Primary,
			} {
				if !strings.Contains(styles, want) {
					t.Errorf("styles for %q omit palette value %q: %s", test.mode, want, styles)
				}
			}
		})
	}
}

func TestThemeStylesAutoIncludesBothColorSchemes(t *testing.T) {
	styles := string(ThemeStyles("auto"))
	for _, want := range []string{
		string(theme.ThemePaletteDark.Background),
		string(theme.ThemePaletteLight.Background),
		"@media(prefers-color-scheme:light){",
	} {
		if !strings.Contains(styles, want) {
			t.Errorf("auto styles omit %q: %s", want, styles)
		}
	}
}
