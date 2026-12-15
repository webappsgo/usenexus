package server

import (
	"bufio"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type accessResponseWriter struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (writer *accessResponseWriter) Unwrap() http.ResponseWriter { return writer.ResponseWriter }

func (writer *accessResponseWriter) WriteHeader(status int) {
	if writer.status != 0 {
		return
	}
	writer.status = status
	writer.ResponseWriter.WriteHeader(status)
}

func (writer *accessResponseWriter) Write(body []byte) (int, error) {
	if writer.status == 0 {
		writer.WriteHeader(http.StatusOK)
	}
	n, err := writer.ResponseWriter.Write(body)
	writer.bytes += int64(n)
	return n, err
}

func (writer *accessResponseWriter) Flush() {
	if writer.status == 0 {
		writer.WriteHeader(http.StatusOK)
	}
	if flusher, ok := writer.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (writer *accessResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	connection, reader, err := http.NewResponseController(writer.ResponseWriter).Hijack()
	if err == nil && writer.status == 0 {
		writer.status = http.StatusSwitchingProtocols
	}
	return connection, reader, err
}

func (writer *accessResponseWriter) Push(target string, options *http.PushOptions) error {
	if pusher, ok := writer.ResponseWriter.(http.Pusher); ok {
		return pusher.Push(target, options)
	}
	return http.ErrNotSupported
}

func (a *App) accessLogMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		wrapped := &accessResponseWriter{ResponseWriter: w}
		next.ServeHTTP(wrapped, r)
		status := wrapped.status
		if status == 0 {
			status = http.StatusOK
		}
		if successfulHealthRequest(r, status) || a.Logger == nil {
			return
		}
		remoteIP := a.clientIP(r)
		requestID := wrapped.Header().Get("X-Request-ID")
		path := safeAccessPath(r.URL.Path)
		referer := safeAccessReferer(r.Referer())
		userAgent := accessLogValue(r.UserAgent())
		query := safeAccessQuery(r.URL.RawQuery)
		latency := time.Since(started)
		message := fmt.Sprintf("%s - - [%s] %q %d %d %q %q", accessLogValue(remoteIP), started.Format("02/Jan/2006:15:04:05 -0700"), accessLogValue(r.Method+" "+path+" "+r.Proto), status, wrapped.bytes, accessLogValue(referer), userAgent)
		level := slogLevelForHTTPStatus(status)
		a.Logger.LogAttrs(r.Context(), level, message,
			// The category drives remote routing; other fields remain structured.
			slog.String("category", accessLogCategory(status)),
			slog.String("request_id", accessLogValue(requestID)),
			slog.String("remote_ip", accessLogValue(remoteIP)),
			slog.String("method", accessLogValue(r.Method)),
			slog.String("path", accessLogValue(path)),
			slog.String("query", accessLogValue(query)),
			slog.String("user_agent", userAgent),
			slog.String("referer", accessLogValue(referer)),
			slog.String("fqdn", accessLogValue(r.Host)),
			slog.String("protocol", accessLogValue(r.Proto)),
			slog.Int("status", status),
			slog.Int64("bytes", wrapped.bytes),
			slog.String("latency", latency.String()),
			slog.Int64("latency_ms", latency.Milliseconds()),
		)
	})
}

func safeAccessQuery(query string) string {
	values, err := url.ParseQuery(query)
	if err != nil {
		return ""
	}
	for key := range values {
		lower := strings.ToLower(key)
		if strings.Contains(lower, "token") || strings.Contains(lower, "password") || strings.Contains(lower, "secret") || lower == "code" || strings.HasSuffix(lower, "_key") {
			values.Set(key, "[redacted]")
		}
	}
	return values.Encode()
}

func safeAccessPath(path string) string {
	parts := strings.Split(path, "/")
	redactNext := false
	for index, part := range parts {
		if redactNext || strings.HasPrefix(part, "adm_") || strings.HasPrefix(part, "own_") || strings.HasPrefix(part, "tok_") {
			parts[index] = "[redacted]"
			redactNext = false
			continue
		}
		switch strings.ToLower(part) {
		case "reset", "verify", "activate", "invitation", "invite-token":
			redactNext = true
		default:
			redactNext = false
		}
	}
	return strings.Join(parts, "/")
}

func safeAccessReferer(referer string) string {
	if referer == "" {
		return "-"
	}
	parsed, err := url.Parse(referer)
	if err != nil {
		return "-"
	}
	parsed.User = nil
	parsed.RawQuery = ""
	parsed.Fragment = ""
	parsed.Path = safeAccessPath(parsed.Path)
	return parsed.String()
}

func successfulHealthRequest(request *http.Request, status int) bool {
	if request.Method != http.MethodGet || status < 200 || status >= 300 {
		return false
	}
	path := request.URL.Path
	return path == "/server/healthz" || path == "/api/healthz" || path == "/healthz" || strings.HasSuffix(path, "/server/healthz")
}

func accessLogValue(value string) string {
	value = strings.Map(func(character rune) rune {
		if character < 32 || character > 126 {
			return '?'
		}
		return character
	}, value)
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(value)
}

func accessLogCategory(_ int) string {
	return "access"
}

func slogLevelForHTTPStatus(status int) slog.Level {
	if status >= 500 {
		return slog.LevelError
	}
	if status >= 400 {
		return slog.LevelWarn
	}
	return slog.LevelInfo
}
