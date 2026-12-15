package graphql

import (
	"fmt"

	"github.com/webappsgo/usenexus/src/common/theme"
)

// ThemeClass returns the site theme class used by the GraphQL explorer.
func ThemeClass(theme string) string {
	switch theme {
	case "light", "auto":
		return "theme-" + theme
	default:
		return "theme-dark"
	}
}

// ThemeStyles returns GraphiQL overrides derived from the shared application palettes.
func ThemeStyles(mode string) string {
	darkScope := ".theme-dark"
	if mode == "auto" {
		darkScope = ".theme-auto"
	}
	dark := graphiqlThemeRules(darkScope, theme.ThemePaletteDark)
	light := graphiqlThemeRules(".theme-light", theme.ThemePaletteLight)
	light += "#graphiql{height:70vh;min-height:35rem;overflow:hidden}"
	dark += "#graphiql{height:70vh;min-height:35rem;overflow:hidden}"
	switch mode {
	case "light":
		return light
	case "auto":
		return dark + "@media(prefers-color-scheme:light){" + graphiqlThemeRules(".theme-auto", theme.ThemePaletteLight) + "#graphiql{height:70vh;min-height:35rem;overflow:hidden}}"
	default:
		return dark
	}
}

func graphiqlThemeRules(scope string, palette theme.ThemePalette) string {
	return fmt.Sprintf("%s .graphiql-container,%s .graphiql-container button,%s .graphiql-container input,%s .graphiql-container textarea{background:%s;color:%s}%s .graphiql-container .topBar,%s .graphiql-container .docExplorerShow,%s .graphiql-container .historyShow{background:%s;color:%s;border-color:%s}%s .graphiql-container .CodeMirror,%s .graphiql-container .result-window{background:%s;color:%s;border-color:%s}%s .graphiql-container a,%s .graphiql-container button:hover{color:%s}",
		scope, scope, scope, scope, palette.Background, palette.Foreground,
		scope, scope, scope, palette.SurfaceAlt, palette.Foreground, palette.Border,
		scope, scope, palette.Surface, palette.Foreground, palette.Border,
		scope, scope, palette.Primary)
}
