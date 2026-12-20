package server

import (
	"net/http"
	"path"
	"strings"

	"github.com/webappsgo/usenexus/src/common/i18n"
)

// PathSecurityMiddleware rejects traversal paths and collapses repeated slashes.
func PathSecurityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		original := r.URL.Path
		rawPath := r.URL.RawPath
		if rawPath == "" {
			rawPath = original
		}
		if strings.Contains(original, "..") || strings.Contains(rawPath, "..") || strings.Contains(strings.ToLower(rawPath), "%2e") {
			message := i18n.TranslateFormat(requestLanguage(r), "errors.validation_failed", map[string]string{"details": "Bad request"})
			http.Error(w, message, http.StatusBadRequest)
			return
		}
		cleaned := path.Clean(original)
		if !strings.HasPrefix(cleaned, "/") {
			cleaned = "/" + cleaned
		}
		if original != "/" && strings.HasSuffix(original, "/") && !strings.HasSuffix(cleaned, "/") {
			cleaned += "/"
		}
		r.URL.Path = cleaned
		next.ServeHTTP(w, r)
	})
}
