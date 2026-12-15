package theme

import "testing"

func TestThemePalettes(t *testing.T) {
	if ThemePaletteDark.Background != "#282a36" || ThemePaletteDark.Foreground != "#f8f8f2" {
		t.Fatal("dark web palette differs from the specification")
	}
	if ThemePaletteLight.Background != "#ffffff" || ThemePaletteLight.Foreground != "#1f2328" {
		t.Fatal("light web palette differs from the specification")
	}
	if TerminalPaletteDark.Foreground != "15" || TerminalPaletteDark.Error != "9" || TerminalPaletteDark.Border != "13" {
		t.Fatal("dark terminal palette differs from the specification")
	}
	if TerminalPaletteLight.Foreground != "0" || TerminalPaletteLight.Error != "1" || TerminalPaletteLight.Border != "4" {
		t.Fatal("light terminal palette differs from the specification")
	}
}
