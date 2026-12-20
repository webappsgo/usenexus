package server

import (
	"encoding/json"
	"fmt"
	"html"
	"io/fs"
	"net/http"
	"path"
	"regexp"
	"strings"

	"github.com/webappsgo/usenexus/src/common/i18n"
)

const pwaBuildCookie = "usenexus_build"

var offlineVariantPattern = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)
var pwaFormTagPattern = regexp.MustCompile(`(?is)<form\b[^>]*>`)
var pwaFormAttributePattern = regexp.MustCompile(`(?i)\b([a-z][a-z0-9_-]*)\s*=\s*("[^"]*"|'[^']*')`)

type pwaManifest struct {
	Name            string            `json:"name"`
	ShortName       string            `json:"short_name"`
	Description     string            `json:"description"`
	StartURL        string            `json:"start_url"`
	Scope           string            `json:"scope"`
	Display         string            `json:"display"`
	Orientation     string            `json:"orientation"`
	BackgroundColor string            `json:"background_color"`
	ThemeColor      string            `json:"theme_color"`
	Categories      []string          `json:"categories"`
	Icons           []pwaManifestIcon `json:"icons"`
	Shortcuts       []pwaShortcut     `json:"shortcuts"`
}

type pwaManifestIcon struct {
	Source  string `json:"src"`
	Sizes   string `json:"sizes"`
	Type    string `json:"type"`
	Purpose string `json:"purpose,omitempty"`
}

type pwaShortcut struct {
	Name  string            `json:"name"`
	URL   string            `json:"url"`
	Icons []pwaManifestIcon `json:"icons,omitempty"`
}

func (a *App) assetStamp() string {
	version := strings.TrimSpace(a.version)
	if version == "" {
		version = "devel"
	}
	commit := strings.TrimSpace(a.commitID)
	if commit == "" {
		commit = "N/A"
	}
	if len(commit) > 7 {
		commit = commit[:7]
	}
	return version + "-" + commit
}

func (a *App) manifestHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "Method not allowed.", http.StatusMethodNotAllowed)
		return
	}
	stamp := a.assetStamp()
	asset := func(name string) string { return "/static/icons/" + name + "?v=" + stamp }
	icons := make([]pwaManifestIcon, 0, 13)
	for _, size := range []int{72, 96, 128, 144, 152, 180, 192, 384, 512} {
		icons = append(icons, pwaManifestIcon{Source: asset(fmt.Sprintf("icon-%d.png", size)), Sizes: fmt.Sprintf("%dx%d", size, size), Type: "image/png"})
	}
	icons = append(icons,
		pwaManifestIcon{Source: asset("icon-maskable-192.png"), Sizes: "192x192", Type: "image/png", Purpose: "maskable"},
		pwaManifestIcon{Source: asset("icon-maskable-512.png"), Sizes: "512x512", Type: "image/png", Purpose: "maskable"},
	)
	manifest := pwaManifest{
		Name: "usenexus", ShortName: "usenexus",
		Description: "A self-hosted Usenet and mailing-list bridge.",
		StartURL:    "/?source=pwa", Scope: "/", Display: "standalone", Orientation: "any",
		BackgroundColor: "#282a36", ThemeColor: "#282a36", Categories: []string{"utilities"},
		Icons:     icons,
		Shortcuts: []pwaShortcut{{Name: "Preferences", URL: "/server/preferences?source=shortcut", Icons: []pwaManifestIcon{{Source: asset("shortcut-preferences.png"), Sizes: "96x96", Type: "image/png"}}}},
	}
	data, err := json.Marshal(manifest)
	if err != nil {
		http.Error(w, "Manifest unavailable.", http.StatusInternalServerError)
		return
	}
	writePWAResource(w, r, "application/manifest+json; charset=utf-8", a.assetStamp(), data)
}

func (a *App) serviceWorkerHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "Method not allowed.", http.StatusMethodNotAllowed)
		return
	}
	data, err := fs.ReadFile(swaggerStaticRoot, "js/sw.js")
	if err != nil {
		http.Error(w, "Service worker unavailable.", http.StatusInternalServerError)
		return
	}
	script := strings.NewReplacer("__BUILD_STAMP__", a.assetStamp()).Replace(string(data))
	worker := []byte(script)
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", fmt.Sprint(len(worker)))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	_, _ = w.Write(worker)
}

func writePWAResource(w http.ResponseWriter, r *http.Request, contentType, stamp string, data []byte) {
	etag := `"` + stamp + `"`
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("ETag", etag)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	if r.Method == http.MethodHead {
		w.Header().Set("Content-Length", fmt.Sprint(len(data)))
		w.WriteHeader(http.StatusOK)
		return
	}
	_, _ = w.Write(data)
}

func (a *App) offlineVariant(r *http.Request) string {
	consent := readCookieConsent(r)
	consentVariant := fmt.Sprintf("e%dp%da%d", boolDigit(consent.Essential), boolDigit(consent.Preferences), boolDigit(consent.Analytics))
	variant := preferenceTheme(r) + "." + requestLanguage(r) + "." + consentVariant
	if !offlineVariantPattern.MatchString(variant) {
		return ""
	}
	return variant
}

func boolDigit(value bool) int {
	if value {
		return 1
	}
	return 0
}

func isTopLevelDocumentNavigation(r *http.Request) bool {
	if r == nil || r.Method != http.MethodGet || r.URL == nil || r.Header.Get("Range") != "" || strings.Contains(strings.ToLower(r.Header.Get("Purpose")+" "+r.Header.Get("Sec-Purpose")), "prefetch") {
		return false
	}
	destination := strings.TrimSpace(r.Header.Get("Sec-Fetch-Dest"))
	mode := strings.TrimSpace(r.Header.Get("Sec-Fetch-Mode"))
	return (destination == "" && mode == "") || (destination == "document" && mode == "navigate") || (destination == "empty" && mode == "navigate")
}

func (a *App) recordBuildStamp(w http.ResponseWriter, r *http.Request) {
	stamp := a.assetStamp()
	if cookie, err := r.Cookie(pwaBuildCookie); err == nil && cookie.Value != stamp {
		a.setClearSiteData(w, "version_change", "cache", "storage")
	}
	http.SetCookie(w, &http.Cookie{
		Name: pwaBuildCookie, Value: stamp, Path: "/", MaxAge: 31536000,
		Secure: securePreferenceRequest(a, r) && !a.isI2PRequest(r), SameSite: http.SameSiteLaxMode,
	})
}

func offlinePublicPagePath(pathname string) bool {
	if pathname == "/" || pathname == "/groups" || pathname == "/server/about" || pathname == "/server/help" || pathname == "/server/help/mcp" || pathname == "/server/privacy" || pathname == "/server/terms" || pathname == "/server/docs/swagger" || pathname == "/server/docs/graphql" {
		return true
	}
	if strings.HasPrefix(pathname, "/groups/") || strings.HasPrefix(pathname, "/articles/") {
		return path.Clean(pathname) == pathname
	}
	return false
}

func hasOnlySharedPWAForms(body string) bool {
	for _, tag := range pwaFormTagPattern.FindAllString(body, -1) {
		attributes := make(map[string]string)
		for _, match := range pwaFormAttributePattern.FindAllStringSubmatch(tag, -1) {
			attributes[strings.ToLower(match[1])] = strings.Trim(match[2], `"'`)
		}
		className := " " + strings.ToLower(attributes["class"]) + " "
		if strings.Contains(className, " theme-toggle-form ") || attributes["action"] == "/server/consent" {
			continue
		}
		return false
	}
	return true
}

func (a *App) offlineCacheEligible(r *http.Request, body string) bool {
	if !isTopLevelDocumentNavigation(r) || r.Header.Get("Authorization") != "" || !offlinePublicPagePath(r.URL.Path) || !hasOnlySharedPWAForms(body) {
		return false
	}
	for key := range r.URL.Query() {
		key = strings.ToLower(key)
		if key != "source" || (r.URL.Query().Get("source") != "pwa" && r.URL.Query().Get("source") != "shortcut") {
			return false
		}
	}
	for _, cookie := range r.Cookies() {
		name := strings.ToLower(cookie.Name)
		if strings.Contains(name, "session") || strings.Contains(name, "owner") || (strings.Contains(name, "token") && name != "csrf_token") {
			return false
		}
	}
	if _, err := r.Cookie(a.adminSessionCookieName()); err == nil {
		return false
	}
	if _, err := r.Cookie(a.userSessionCookieName()); err == nil {
		return false
	}
	return a.offlineVariant(r) != ""
}

func (a *App) pwaHeadMarkup(r *http.Request) string {
	lang := requestLanguage(r)
	stringsJSON, _ := json.Marshal(map[string]string{
		"lang": lang, "dir": i18n.Direction(lang),
		"title":               i18n.Translate(lang, "offline.title"),
		"heading":             i18n.Translate(lang, "offline.heading"),
		"message":             i18n.Translate(lang, "offline.message"),
		"unavailable_title":   i18n.Translate(lang, "offline.unavailable_title"),
		"unavailable_heading": i18n.Translate(lang, "offline.unavailable_heading"),
		"unavailable_message": i18n.Translate(lang, "offline.unavailable_message"),
		"reload":              i18n.Translate(lang, "offline.reload"),
	})
	stamp := a.assetStamp()
	asset := func(name string) string { return "/static/" + name + "?v=" + stamp }
	return `<meta name="build-stamp" content="` + html.EscapeString(stamp) + `"><link rel="manifest" href="/manifest.json"><meta name="theme-color" content="#282a36"><link rel="icon" sizes="16x16" href="` + asset("icons/favicon-16.png") + `"><link rel="icon" sizes="32x32" href="` + asset("icons/favicon-32.png") + `"><meta name="apple-mobile-web-app-capable" content="yes"><meta name="apple-mobile-web-app-status-bar-style" content="black-translucent"><meta name="apple-mobile-web-app-title" content="usenexus"><link rel="apple-touch-icon" href="` + asset("icons/icon-180.png") + `"><link rel="apple-touch-startup-image" href="` + asset("splash/iphone-1179x2556.png") + `" media="(device-width: 393px) and (device-height: 852px) and (-webkit-device-pixel-ratio: 3)"><link rel="apple-touch-startup-image" href="` + asset("splash/iphone-1284x2778.png") + `" media="(device-width: 428px) and (device-height: 926px) and (-webkit-device-pixel-ratio: 3)"><meta name="offline-strings" content="` + html.EscapeString(string(stringsJSON)) + `">`
}

func pwaOfflineIndicator(r *http.Request) string {
	return `<div id="offline-indicator" class="offline-indicator" role="status" aria-live="polite" hidden>` + html.EscapeString(i18n.Translate(requestLanguage(r), "offline.message")) + `</div>`
}

func (a *App) applyPWAMetadata(r *http.Request, body string, publicOffline bool) string {
	lower := strings.ToLower(body)
	if head := strings.Index(lower, "</head>"); head >= 0 && !strings.Contains(lower, `rel="manifest"`) {
		body = body[:head] + a.pwaHeadMarkup(r) + body[head:]
		lower = strings.ToLower(body)
	}
	if publicOffline {
		variant := a.offlineVariant(r)
		meta := `<meta name="offline-variant" content="` + html.EscapeString(variant) + `">`
		if head := strings.Index(lower, "</head>"); head >= 0 {
			if !strings.Contains(lower, `name="offline-variant"`) {
				body = body[:head] + meta + body[head:]
			}
			lower = strings.ToLower(body)
			if !isTextBrowser(r.UserAgent()) && !strings.HasPrefix(r.URL.Path, "/server/docs/") && !strings.Contains(lower, "/static/js/app.js") {
				script := `<script defer src="/static/js/app.js?v=` + html.EscapeString(a.assetStamp()) + `"></script>`
				body = body[:head] + script + body[head:]
			}
		}
	}
	if main := strings.Index(strings.ToLower(body), "<main"); main >= 0 && !strings.Contains(body, `id="offline-indicator"`) {
		if end := strings.IndexByte(body[main:], '>'); end >= 0 {
			end += main + 1
			body = body[:end] + pwaOfflineIndicator(r) + body[end:]
		}
	}
	return body
}
