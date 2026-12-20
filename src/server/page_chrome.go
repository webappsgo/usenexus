package server

import (
	"bytes"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"

	"github.com/webappsgo/usenexus/src/common/i18n"
	"github.com/webappsgo/usenexus/src/config"
)

const maxBufferedPageResponseBytes = 2 << 20

type bufferedPageResponse struct {
	destination http.ResponseWriter
	header      http.Header
	body        bytes.Buffer
	status      int
	streaming   bool
}

func newBufferedPageResponse(destination http.ResponseWriter) *bufferedPageResponse {
	return &bufferedPageResponse{destination: destination, header: make(http.Header)}
}

func (w *bufferedPageResponse) Header() http.Header {
	return w.header
}

func (w *bufferedPageResponse) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}

func (w *bufferedPageResponse) Write(data []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	if w.streaming {
		return w.destination.Write(data)
	}
	if w.body.Len()+len(data) > maxBufferedPageResponseBytes {
		w.flushBufferedResponse()
		return w.destination.Write(data)
	}
	return w.body.Write(data)
}

func (w *bufferedPageResponse) flushBufferedResponse() {
	for key, values := range w.header {
		w.destination.Header()[key] = append([]string(nil), values...)
	}
	status := w.status
	if status == 0 {
		status = http.StatusOK
	}
	w.destination.WriteHeader(status)
	if w.body.Len() > 0 {
		_, _ = w.destination.Write(w.body.Bytes())
	}
	w.streaming = true
}

func (a *App) pageChromeMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if (r.Method != http.MethodGet && r.Method != http.MethodPost) || !strings.Contains(r.Header.Get("Accept"), "text/html") || strings.Contains(r.Header.Get("Accept"), "text/event-stream") || r.Header.Get("Range") != "" || strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/static/") || r.URL.Path == "/mcp" || r.Header.Get("Upgrade") != "" {
			next.ServeHTTP(w, r)
			return
		}
		buffered := newBufferedPageResponse(w)
		next.ServeHTTP(buffered, r)
		prefix := a.requestBaseURLPrefix(r)
		if location := buffered.header.Get("Location"); location != "" {
			buffered.header.Set("Location", prefixLocation(location, prefix))
		}
		if buffered.streaming {
			return
		}
		body := buffered.body.String()
		contentType := strings.ToLower(buffered.header.Get("Content-Type"))
		if buffered.status >= http.StatusBadRequest && !strings.Contains(contentType, "text/html") && !strings.Contains(contentType, "application/json") && !strings.HasPrefix(r.URL.Path, "/api/") && !strings.HasPrefix(r.URL.Path, "/static/") && r.URL.Path != "/mcp" {
			page := httptest.NewRecorder()
			title := http.StatusText(buffered.status)
			if title == "" {
				title = "Request failed"
			}
			message := "The request could not be completed."
			if buffered.status < http.StatusInternalServerError {
				if detail := strings.TrimSpace(body); detail != "" && len(detail) <= 512 && !strings.ContainsAny(detail, "\r\n") {
					message = detail
				}
			}
			a.renderErrorPage(page, r, buffered.status, title, message)
			body = page.Body.String()
			buffered.header.Set("Content-Type", "text/html; charset=utf-8")
			buffered.header.Set("Cache-Control", "no-store")
			buffered.header.Del("Content-Length")
			buffered.header.Del("ETag")
			contentType = "text/html; charset=utf-8"
		}
		if buffered.status == http.StatusNoContent || buffered.status == http.StatusNotModified || !strings.Contains(contentType, "text/html") {
			writeBufferedResponse(w, buffered, body)
			return
		}
		body = a.ensurePageChrome(body)
		if !strings.HasPrefix(r.URL.Path, "/debug/") {
			body = a.ensurePageBanners(buffered, r, body)
		}
		body = addServerFlashMessage(body, r)
		body = stampStaticReferences(body, a.assetStamp())
		body = prefixHTMLURLs(body, prefix)
		status := buffered.status
		if status == 0 {
			status = http.StatusOK
		}
		publicOffline := status >= 200 && status < 300 && a.offlineCacheEligible(r, body)
		body = a.applyPWAMetadata(r, body, publicOffline)
		body = prefixHTMLURLs(body, prefix)
		if status >= 200 && status < 300 && isTopLevelDocumentNavigation(r) {
			a.recordBuildStamp(buffered, r)
		}
		buffered.header.Set("X-Build", a.assetStamp())
		buffered.header.Set("Cache-Control", "no-store")
		buffered.header.Set("ETag", `"`+a.assetStamp()+`"`)
		if publicOffline {
			buffered.header.Add("Vary", "Cookie")
			buffered.header.Add("Vary", "Accept-Language")
			buffered.header.Set("X-Offline-Cache", "public")
			buffered.header.Set("X-Offline-Variant", a.offlineVariant(r))
		} else {
			buffered.header.Del("X-Offline-Cache")
			buffered.header.Del("X-Offline-Variant")
		}
		buffered.header.Del("Content-Length")
		writeBufferedResponse(w, buffered, body)
	})
}

var unversionedStaticReference = regexp.MustCompile(`(/static/[A-Za-z0-9_./-]+)(?:\?v=[^"' ]*)?(["'])`)

func stampStaticReferences(body, stamp string) string {
	return unversionedStaticReference.ReplaceAllString(body, `${1}?v=`+stamp+`${2}`)
}

func (a *App) ensurePageBanners(w http.ResponseWriter, r *http.Request, body string) string {
	csrf := pageCSRFToken(a, w, r)
	consent := string(consentBannerHTML([]*App{a}, r, csrf))
	announcements := string(announcementBannersHTML([]*App{a}, r, csrf))
	if consent != "" {
		body = strings.ReplaceAll(body, consent, "")
	}
	if announcements != "" {
		body = strings.ReplaceAll(body, announcements, "")
	}

	var banners strings.Builder
	adminPrefix := "/server/" + strings.Trim(a.configSnapshot().Server.AdminPath, "/")
	if a.Store != nil && a.Store.IsDegraded() && (r.URL.Path == adminPrefix || strings.HasPrefix(r.URL.Path, adminPrefix+"/")) {
		banners.WriteString(`<div class="alert alert-error" role="alert">`)
		banners.WriteString(html.EscapeString(a.Store.DegradedMessage()))
		banners.WriteString(`</div>`)
	}
	banners.WriteString(announcements)
	lang := requestLanguage(r)
	fmt.Fprintf(&banners, `<div class="banner-dock" id="banner-dock" aria-live="polite" data-update-available="%s" data-update-now="%s" data-update-later="%s">`,
		html.EscapeString(i18n.Translate(lang, "update.available")),
		html.EscapeString(i18n.Translate(lang, "update.now")),
		html.EscapeString(i18n.Translate(lang, "update.later")),
	)
	banners.WriteString(consent)
	banners.WriteString(`</div>`)

	lowerBody := strings.ToLower(body)
	bodyOpen := strings.Index(lowerBody, "<body")
	if bodyOpen < 0 {
		return body
	}
	bodyEnd := strings.IndexByte(body[bodyOpen:], '>')
	if bodyEnd < 0 {
		return body
	}
	insertionPoint := bodyOpen + bodyEnd + 1
	for range 2 {
		anchorEnd := strings.Index(lowerBody[insertionPoint:], "</a>")
		if anchorEnd < 0 {
			break
		}
		insertionPoint += anchorEnd + len("</a>")
	}
	return body[:insertionPoint] + banners.String() + body[insertionPoint:]
}

func pageCSRFToken(a *App, w http.ResponseWriter, r *http.Request) string {
	return ensurePreferenceCSRF(w, r, a)
}

func addServerFlashMessage(body string, r *http.Request) string {
	if r.Method != http.MethodGet {
		return body
	}
	message, className, role := strings.TrimSpace(r.URL.Query().Get("status")), "alert-success", "status"
	if problem := r.URL.Query().Get("error"); problem != "" {
		message, className, role = strings.TrimSpace(problem), "alert-error", "alert"
	}
	if message == "" || len(message) > 512 {
		return body
	}
	escapedMessage := html.EscapeString(message)
	if strings.Contains(body, escapedMessage) {
		return body
	}
	markup := fmt.Sprintf(`<div class="alert %s" role="%s">%s</div>`, className, role, escapedMessage)
	lowerBody := strings.ToLower(body)
	if headingEnd := strings.Index(lowerBody, "</h1>"); headingEnd >= 0 {
		headingEnd += len("</h1>")
		return body[:headingEnd] + markup + body[headingEnd:]
	}
	mainStart := strings.Index(lowerBody, "<main")
	if mainStart < 0 {
		return body
	}
	mainEnd := strings.IndexByte(body[mainStart:], '>')
	if mainEnd < 0 {
		return body
	}
	mainEnd += mainStart + 1
	return body[:mainEnd] + markup + body[mainEnd:]
}

func (a *App) ensurePageChrome(body string) string {
	lowerBody := strings.ToLower(body)
	headClose := strings.Index(lowerBody, "</head>")
	bodyOpen := strings.Index(lowerBody, "<body")
	if headClose < 0 || bodyOpen < 0 {
		return body
	}
	cfg := a.configSnapshot()
	settings := cfg.Server.Notifications.WebUI
	if !strings.Contains(lowerBody, "/static/css/runtime.css") {
		link := fmt.Sprintf(`<link rel="stylesheet" href="/static/css/runtime.css?v=%s">`, runtimeCSSVersion(cfg))
		commonCSS := strings.Index(lowerBody, `href="/static/css/common.css"`)
		if commonCSS >= 0 {
			commonEnd := strings.IndexByte(body[commonCSS:], '>')
			if commonEnd >= 0 {
				commonEnd += commonCSS + 1
				body = body[:commonEnd] + link + body[commonEnd:]
			} else {
				body = body[:headClose] + link + body[headClose:]
			}
		} else {
			body = body[:headClose] + link + body[headClose:]
		}
	}
	verification := siteVerificationMetaTags(cfg.Server.SEO.Verification)
	if verification != "" {
		lowerBody = strings.ToLower(body)
		if headClose := strings.Index(lowerBody, "</head>"); headClose >= 0 {
			body = body[:headClose] + verification + body[headClose:]
		}
	}
	container := fmt.Sprintf(`<div id="toast-container" class="toast-container" role="status" aria-label="Notifications" data-toast-duration="%d" data-toast-warning-duration="%d"></div>`, settings.Duration, settings.WarningDuration)
	return placeToastRegion(body, container)
}

func siteVerificationMetaTags(verification config.VerificationConfig) string {
	var tags strings.Builder
	providers := []struct {
		attribute, name, content string
		config                   config.VerificationConfig
	}{
		{"name", "google-site-verification", verification.Google, config.VerificationConfig{Google: verification.Google}},
		{"name", "msvalidate.01", verification.Bing, config.VerificationConfig{Bing: verification.Bing}},
		{"name", "yandex-verification", verification.Yandex, config.VerificationConfig{Yandex: verification.Yandex}},
		{"name", "baidu-site-verification", verification.Baidu, config.VerificationConfig{Baidu: verification.Baidu}},
		{"name", "p:domain_verify", verification.Pinterest, config.VerificationConfig{Pinterest: verification.Pinterest}},
		{"property", "fb:domain_verification", verification.Facebook, config.VerificationConfig{Facebook: verification.Facebook}},
	}
	for _, provider := range providers {
		if provider.content == "" || config.ValidateSiteVerificationConfig(provider.config) != nil {
			continue
		}
		fmt.Fprintf(&tags, `<meta %s="%s" content="%s">`, provider.attribute, html.EscapeString(provider.name), html.EscapeString(provider.content))
	}
	for _, tag := range verification.Custom {
		if config.ValidateSiteVerificationConfig(config.VerificationConfig{Custom: []config.VerificationMetaTag{tag}}) != nil {
			continue
		}
		if tag.Name != "" {
			fmt.Fprintf(&tags, `<meta name="%s" content="%s">`, html.EscapeString(tag.Name), html.EscapeString(tag.Content))
		} else {
			fmt.Fprintf(&tags, `<meta property="%s" content="%s">`, html.EscapeString(tag.Property), html.EscapeString(tag.Content))
		}
	}
	return tags.String()
}

func placeToastRegion(body, replacement string) string {
	lowerBody := strings.ToLower(body)
	if id := strings.Index(lowerBody, `id="toast-container"`); id >= 0 {
		start := strings.LastIndex(lowerBody[:id], "<div")
		if start >= 0 {
			tagEnd := strings.IndexByte(lowerBody[id:], '>')
			if tagEnd >= 0 {
				tagEnd += id + 1
				close := strings.Index(lowerBody[tagEnd:], "</div>")
				if close >= 0 {
					close += tagEnd + len("</div>")
					body = body[:start] + body[close:]
					lowerBody = strings.ToLower(body)
				}
			}
		}
	}

	insertionPoint := -1
	if overlay := strings.Index(lowerBody, "nav-overlay"); overlay >= 0 {
		if close := strings.Index(lowerBody[overlay:], "</label>"); close >= 0 {
			insertionPoint = overlay + close + len("</label>")
		}
	}
	if insertionPoint < 0 {
		if footer := strings.Index(lowerBody, "</footer>"); footer >= 0 {
			insertionPoint = footer + len("</footer>")
		}
	}
	if insertionPoint < 0 {
		bodyOpen := strings.Index(lowerBody, "<body")
		if bodyOpen < 0 {
			return body
		}
		bodyEnd := strings.IndexByte(body[bodyOpen:], '>')
		if bodyEnd < 0 {
			return body
		}
		insertionPoint = bodyOpen + bodyEnd + 1
	}
	return body[:insertionPoint] + replacement + body[insertionPoint:]
}

func writeBufferedResponse(destination http.ResponseWriter, buffered *bufferedPageResponse, body string) {
	for key, values := range buffered.header {
		destination.Header()[key] = append([]string(nil), values...)
	}
	status := buffered.status
	if status == 0 {
		status = http.StatusOK
	}
	destination.WriteHeader(status)
	if status != http.StatusNoContent && status != http.StatusNotModified {
		_, _ = destination.Write([]byte(body))
	}
}
