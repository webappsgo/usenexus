package server

import (
	"net/http"
	"strings"

	"github.com/webappsgo/usenexus/src/config"
)

func (a *App) requestBaseURLPrefix(r *http.Request) string {
	settings := a.configSnapshot()
	prefix := strings.TrimSpace(settings.Server.BaseURL)
	if prefix == "" || prefix == "/" {
		prefix = strings.TrimSpace(settings.Web.BaseURL)
	}
	if r != nil && a.isTrustedPeer(r) {
		for _, header := range []string{"X-Forwarded-Prefix", "X-Forwarded-Path", "X-Script-Name"} {
			if candidate, valid := safeForwardedPrefix(firstHeaderValue(r.Header.Values(header))); valid {
				prefix = candidate
				break
			}
		}
	}
	if config.ValidateBaseURL(prefix) != nil || prefix == "/" {
		return ""
	}
	return strings.TrimRight(prefix, "/")
}

func (a *App) baseURLMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		prefix := a.requestBaseURLPrefix(r)
		if prefix == "" {
			next.ServeHTTP(w, r)
			return
		}
		path := r.URL.Path
		if path == prefix || path == prefix+"/" {
			path = "/"
		} else if strings.HasPrefix(path, prefix+"/") {
			path = strings.TrimPrefix(path, prefix)
		} else if a.hasTrustedForwardedPrefix(r) {
			next.ServeHTTP(w, r)
			return
		} else {
			request := r.Clone(r.Context())
			urlCopy := *r.URL
			urlCopy.Path, urlCopy.RawPath = "/__baseurl_not_found__", ""
			request.URL = &urlCopy
			request.RequestURI = urlCopy.RequestURI()
			next.ServeHTTP(w, request)
			return
		}
		request := r.Clone(r.Context())
		urlCopy := *r.URL
		urlCopy.Path, urlCopy.RawPath = path, ""
		request.URL = &urlCopy
		request.RequestURI = urlCopy.RequestURI()
		next.ServeHTTP(w, request)
	})
}

func (a *App) hasTrustedForwardedPrefix(r *http.Request) bool {
	if r == nil || !a.isTrustedPeer(r) {
		return false
	}
	for _, header := range []string{"X-Forwarded-Prefix", "X-Forwarded-Path", "X-Script-Name"} {
		if value := firstHeaderValue(r.Header.Values(header)); value != "" {
			if _, valid := safeForwardedPrefix(value); valid {
				return true
			}
		}
	}
	return false
}

func prefixHTMLURLs(body, prefix string) string {
	if prefix == "" {
		return body
	}
	for _, attribute := range []string{"href", "src", "action", "formaction", "poster"} {
		for _, quote := range []string{"\"", "'"} {
			needle := attribute + "=" + quote + "/"
			start := 0
			for {
				index := strings.Index(body[start:], needle)
				if index < 0 {
					break
				}
				index += start
				pathStart := index + len(needle)
				end := strings.IndexByte(body[pathStart:], quote[0])
				if end < 0 {
					break
				}
				end += pathStart
				path := body[pathStart-1 : end]
				if !strings.HasPrefix(path, "//") && path != prefix && !strings.HasPrefix(path, prefix+"/") {
					body = body[:pathStart-1] + prefix + "/" + body[pathStart:]
					end += len(prefix)
				}
				start = end + 1
			}
		}
	}
	return body
}

func prefixLocation(location, prefix string) string {
	if prefix == "" || !strings.HasPrefix(location, "/") || strings.HasPrefix(location, "//") || location == prefix || strings.HasPrefix(location, prefix+"/") {
		return location
	}
	return prefix + location
}
