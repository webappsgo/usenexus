package swagger

import (
	"fmt"
	"html/template"

	"github.com/webappsgo/usenexus/src/common/theme"
)

// ThemeStyles returns Swagger UI CSS variables drawn from the shared application palettes.
func ThemeStyles(mode string) template.CSS {
	if mode == "auto" {
		return themeRules(theme.ThemePaletteDark) + template.CSS("@media(prefers-color-scheme:light){") + themeRules(theme.ThemePaletteLight) + template.CSS("}")
	}
	if mode == "light" {
		return themeRules(theme.ThemePaletteLight)
	}
	return themeRules(theme.ThemePaletteDark)
}

func themeRules(palette theme.ThemePalette) template.CSS {
	return template.CSS(fmt.Sprintf(
		".swagger-ui{background:%s;color:%s}.swagger-ui .scheme-container,.swagger-ui .opblock .opblock-section-header{background:%s}.swagger-ui .info .title,.swagger-ui .opblock-tag,.swagger-ui .opblock .opblock-summary-description{color:%s}.swagger-ui .opblock,.swagger-ui input,.swagger-ui select,.swagger-ui textarea{border-color:%s;color:%s}.swagger-ui a,.swagger-ui .btn{color:%s}",
		palette.Background, palette.Foreground, palette.SurfaceAlt, palette.Foreground, palette.Border, palette.Foreground, palette.Primary,
	))
}
