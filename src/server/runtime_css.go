package server

import (
	"crypto/sha256"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"

	"github.com/webappsgo/usenexus/src/config"
)

func runtimeCSS(cfg config.Config) []byte {
	settings := cfg.Server.Notifications.WebUI
	blockStart, blockEnd := "var(--space-4)", "auto"
	inlineStart, inlineEnd := "auto", "var(--space-4)"
	switch settings.Position {
	case "top-left":
		inlineStart, inlineEnd = "var(--space-4)", "auto"
	case "bottom-right":
		blockStart, blockEnd = "auto", "var(--space-4)"
	case "bottom-left":
		blockStart, blockEnd = "auto", "var(--space-4)"
		inlineStart, inlineEnd = "var(--space-4)", "auto"
	}
	css := fmt.Sprintf("@layer tokens { :root { --toast-duration: %ds; --toast-duration-warning: %ds; --toast-inset-block-start: %s; --toast-inset-block-end: %s; --toast-inset-inline-start: %s; --toast-inset-inline-end: %s; } }\n", settings.Duration, settings.WarningDuration, blockStart, blockEnd, inlineStart, inlineEnd)
	if accent := strings.TrimSpace(cfg.Web.UI.Accent); accent != "" && len(accent) == 7 && accent[0] == '#' {
		if _, err := strconv.ParseUint(accent[1:], 16, 24); err == nil {
			dark := contrastAccent(accent, "#282a36", true)
			light := contrastAccent(accent, "#ffffff", false)
			css += fmt.Sprintf("@layer tokens { :root { --color-primary: %s; --color-primary-bg: %s; } html.theme-light { --color-primary: %s; --color-primary-bg: %s; } @media (prefers-color-scheme: light) { html.theme-auto { --color-primary: %s; --color-primary-bg: %s; } } }\n", dark, rgba(dark, .15), light, rgba(light, .12), light, rgba(light, .12))
		}
	}
	return []byte(css)
}

func runtimeCSSVersion(cfg config.Config) string {
	return fmt.Sprintf("%x", sha256.Sum256(runtimeCSS(cfg)))
}

func (a *App) generatedRuntimeCSS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "Method not allowed.", http.StatusMethodNotAllowed)
		return
	}
	content := runtimeCSS(a.configSnapshot())
	etag := fmt.Sprintf("\"%x\"", sha256.Sum256(content))
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("ETag", etag)
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	_, _ = w.Write(content)
}

func contrastAccent(hexColor, background string, lighten bool) string {
	r, g, b := colorChannels(hexColor)
	bgR, bgG, bgB := colorChannels(background)
	h, s, l := rgbToHSL(r, g, b)
	for contrastRatio(r, g, b, bgR, bgG, bgB) < 4.5 && l >= 0 && l <= 1 {
		if lighten {
			l += .01
		} else {
			l -= .01
		}
		r, g, b = hslToRGB(h, s, math.Max(0, math.Min(1, l)))
		if (lighten && l > 1) || (!lighten && l < 0) {
			break
		}
	}
	return fmt.Sprintf("#%02x%02x%02x", r, g, b)
}

func colorChannels(value string) (int, int, int) {
	parsed, _ := strconv.ParseUint(strings.TrimPrefix(value, "#"), 16, 24)
	return int(parsed >> 16), int((parsed >> 8) & 0xff), int(parsed & 0xff)
}

func rgbToHSL(r, g, b int) (float64, float64, float64) {
	rf, gf, bf := float64(r)/255, float64(g)/255, float64(b)/255
	maxv, minv := math.Max(rf, math.Max(gf, bf)), math.Min(rf, math.Min(gf, bf))
	delta, l := maxv-minv, (maxv+minv)/2
	if delta == 0 {
		return 0, 0, l
	}
	s := delta / (1 - math.Abs(2*l-1))
	h := 0.0
	switch maxv {
	case rf:
		h = math.Mod((gf-bf)/delta, 6)
	case gf:
		h = (bf-rf)/delta + 2
	default:
		h = (rf-gf)/delta + 4
	}
	return h * 60, s, l
}

func hslToRGB(h, s, l float64) (int, int, int) {
	c := (1 - math.Abs(2*l-1)) * s
	x := c * (1 - math.Abs(math.Mod(h/60, 2)-1))
	m := l - c/2
	var r, g, b float64
	switch {
	case h < 60:
		r, g = c, x
	case h < 120:
		r, g = x, c
	case h < 180:
		g, b = c, x
	case h < 240:
		g, b = x, c
	case h < 300:
		r, b = x, c
	default:
		r, b = c, x
	}
	return int(math.Round((r + m) * 255)), int(math.Round((g + m) * 255)), int(math.Round((b + m) * 255))
}

func contrastRatio(r, g, b, br, bg, bb int) float64 {
	linear := func(v int) float64 {
		c := float64(v) / 255
		if c <= .04045 {
			return c / 12.92
		}
		return math.Pow((c+.055)/1.055, 2.4)
	}
	lum := func(r, g, b int) float64 { return .2126*linear(r) + .7152*linear(g) + .0722*linear(b) }
	a, z := lum(r, g, b), lum(br, bg, bb)
	if a < z {
		a, z = z, a
	}
	return (a + .05) / (z + .05)
}

func rgba(value string, alpha float64) string {
	r, g, b := colorChannels(value)
	return fmt.Sprintf("rgba(%d, %d, %d, %.2f)", r, g, b, alpha)
}
