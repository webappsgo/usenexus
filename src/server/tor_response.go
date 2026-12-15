package server

import (
	"net/http"
	"strings"
)

type torResponseWriter struct {
	http.ResponseWriter
	app       *App
	request   *http.Request
	status    int
	tor       bool
	i2p       bool
	secure    bool
	onionHost string
}

func (a *App) torResponseMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		onionHost := a.torOnionAddress()
		tor := a.isTorRequest(r)
		i2p := a.isI2PRequest(r)
		secure := tor || !i2p && (r.TLS != nil || strings.HasPrefix(a.publicURL(r, "/"), "https://"))
		next.ServeHTTP(&torResponseWriter{ResponseWriter: w, app: a, request: r, tor: tor, i2p: i2p, secure: secure, onionHost: onionHost}, r)
	})
}

func (w *torResponseWriter) WriteHeader(status int) {
	if w.status != 0 {
		return
	}
	w.status = status
	if w.i2p {
		removeSecureCookies(w.Header())
	} else if w.secure || w.tor {
		forceSecureCookies(w.Header())
	}
	if w.tor {
		w.Header().Del("Strict-Transport-Security")
	} else if !w.i2p {
		if onionLocation := w.onionLocation(status); onionLocation != "" {
			w.Header().Set("Onion-Location", onionLocation)
		}
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *torResponseWriter) Write(body []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(body)
}

func (w *torResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *torResponseWriter) Flush() {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (w *torResponseWriter) onionLocation(status int) string {
	if w.onionHost == "" || status < http.StatusOK || status >= http.StatusMultipleChoices || w.request.Method != http.MethodGet || strings.HasPrefix(w.request.URL.Path, "/server/security/report/") || isAPIPath(w.request.URL.Path, w.app.configSnapshot().Server.APIVersion) || strings.HasPrefix(w.request.URL.Path, "/static/") || !strings.Contains(strings.ToLower(w.Header().Get("Content-Type")), "text/html") || !strings.Contains(strings.ToLower(w.request.Header.Get("Accept")), "text/html") {
		return ""
	}
	path := w.request.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	if query := w.request.URL.RawQuery; query != "" {
		path += "?" + query
	}
	return "http://" + w.onionHost + w.app.requestBaseURLPrefix(w.request) + "/" + strings.TrimLeft(path, "/")
}

func forceSecureCookies(header http.Header) {
	values := header.Values("Set-Cookie")
	if len(values) == 0 {
		return
	}
	header.Del("Set-Cookie")
	for _, value := range values {
		secure := false
		for _, attribute := range strings.Split(value, ";")[1:] {
			if strings.EqualFold(strings.TrimSpace(attribute), "secure") {
				secure = true
				break
			}
		}
		if !secure {
			value += "; Secure"
		}
		header.Add("Set-Cookie", value)
	}
}

func removeSecureCookies(header http.Header) {
	values := header.Values("Set-Cookie")
	if len(values) == 0 {
		return
	}
	header.Del("Set-Cookie")
	for _, value := range values {
		parts := strings.Split(value, ";")
		filtered := parts[:1]
		for _, attribute := range parts[1:] {
			if !strings.EqualFold(strings.TrimSpace(attribute), "secure") {
				filtered = append(filtered, attribute)
			}
		}
		header.Add("Set-Cookie", strings.Join(filtered, ";"))
	}
}
