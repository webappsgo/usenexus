package server

import (
	"fmt"
	"html"
	"log/slog"
	"net/http"
	"runtime/debug"
	"strings"
)

func RecoverMiddleware(next http.Handler) http.Handler {
	return recoverMiddleware(next, slog.Default(), false, nil, nil)
}

func (a *App) recoverMiddleware(next http.Handler) http.Handler {
	settings := a.configSnapshot()
	render := func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if recover() != nil {
				renderFallbackError(w, r, http.StatusInternalServerError)
			}
		}()
		a.renderErrorPage(w, r, http.StatusInternalServerError, "Internal server error", "The request could not be completed.")
	}
	return recoverMiddleware(next, a.Logger, settings.Server.Mode == "development" || settings.Server.Mode == "debug", a.PanicStackLogger, render)
}

func recoverMiddleware(next http.Handler, logger *slog.Logger, includeStack bool, stackLogger func(string, string), render func(http.ResponseWriter, *http.Request)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if recovered := recover(); recovered != nil {
				requestID := w.Header().Get("X-Request-ID")
				attributes := []any{"type", fmt.Sprintf("%T", recovered)}
				if requestID != "" {
					attributes = append(attributes, "request_id", requestID)
				}
				if logger != nil {
					logger.Error("panic recovered", attributes...)
				}
				if includeStack && stackLogger != nil {
					stackLogger(requestID, string(debug.Stack()))
				}
				if render != nil {
					render(w, r)
				} else {
					renderFallbackError(w, r, http.StatusInternalServerError)
				}
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func renderFallbackError(w http.ResponseWriter, r *http.Request, status int) {
	requestID := RequestIDFromContext(r.Context())
	if requestID == "" {
		requestID = w.Header().Get("X-Request-ID")
	}
	message := http.StatusText(status)
	if requestID != "" {
		message += " Request ID: " + requestID
	}
	if strings.Contains(strings.ToLower(r.Header.Get("Accept")), "application/json") || strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/mcp" {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Del("Content-Length")
		w.Header().Del("ETag")
		w.WriteHeader(status)
		_, _ = fmt.Fprintf(w, "{\"ok\":false,\"error\":\"SERVER_ERROR\",\"message\":%q}\n", message)
		return
	}
	if message == "" {
		status = http.StatusInternalServerError
		message = http.StatusText(status)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Del("Content-Length")
	w.Header().Del("ETag")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>%d %s</title></head><body><main><h1>%d %s</h1><p>%s</p><p><a href=\"/\">Home</a></p></main></body></html>", status, html.EscapeString(http.StatusText(status)), status, html.EscapeString(http.StatusText(status)), html.EscapeString(message))
}
