package server

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/logdelivery"
)

type accessResponseWriter struct {
	http.ResponseWriter
	status        int
	bytes         int64
	captureLimit  int
	captured      []byte
	captureBody   bool
	bodyTruncated bool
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
	if writer.captureBody && n > 0 {
		remaining := writer.captureLimit - len(writer.captured)
		if remaining > n {
			remaining = n
		}
		if remaining > 0 {
			writer.captured = append(writer.captured, body[:remaining]...)
		}
		if n > remaining {
			writer.bodyTruncated = true
		}
	}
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
		settings := a.configSnapshot()
		captureBodies := settings.Server.DebugEnabled && settings.Debug.LogBodies
		bodyLimit := 0
		var requestBody []byte
		requestBodyTruncated := false
		if captureBodies {
			limit, err := config.ParseByteSize(settings.Debug.MaxBodyLogSize)
			if err == nil && limit > 0 && limit <= 10<<20 {
				bodyLimit = int(limit)
				if r.Body != nil && r.ContentLength < 0 {
					requestBodyTruncated = true
				} else if r.Body != nil {
					if r.ContentLength <= int64(bodyLimit) {
						requestBody, _ = io.ReadAll(r.Body)
						r.Body = io.NopCloser(bytes.NewReader(requestBody))
					} else {
						requestBodyTruncated = true
					}
				}
			}
		}
		started := time.Now()
		wrapped := &accessResponseWriter{ResponseWriter: w, captureLimit: bodyLimit, captureBody: captureBodies && bodyLimit > 0}
		next.ServeHTTP(wrapped, r)
		status := wrapped.status
		if status == 0 {
			status = http.StatusOK
		}
		if settings.Server.DebugEnabled && a.Logger != nil {
			a.Logger.Debug("debug HTTP exchange",
				slog.Any("request_headers", debugHeaders(r.Header, logdelivery.SecretValues(settings))),
				slog.Any("response_headers", debugHeaders(wrapped.Header(), logdelivery.SecretValues(settings))),
				slog.Int("status", status),
				slog.Int64("response_bytes", wrapped.bytes),
				slog.Duration("duration", time.Since(started)),
			)
		}
		if captureBodies && bodyLimit > 0 && a.Logger != nil {
			secrets := logdelivery.SecretValues(settings)
			requestBodyLog := formatDebugBody(requestBody, r.Header.Get("Content-Type"), secrets, requestBodyTruncated)
			responseBodyLog := formatDebugBody(wrapped.captured, wrapped.Header().Get("Content-Type"), secrets, wrapped.bodyTruncated)
			if r.Header.Get("Content-Encoding") != "" {
				requestBodyLog = "[omitted: encoded body]"
			}
			if wrapped.Header().Get("Content-Encoding") != "" {
				responseBodyLog = "[omitted: encoded body]"
			}
			a.Logger.Debug("debug HTTP bodies",
				slog.String("request_body", requestBodyLog),
				slog.String("response_body", responseBodyLog),
			)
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
		recordDebugRequest(latency, status)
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

func debugHeaders(headers http.Header, secrets []string) map[string]any {
	values := make(map[string]any, len(headers))
	for name, entries := range headers {
		lowerName := strings.ToLower(name)
		if lowerName == "authorization" || lowerName == "proxy-authorization" || lowerName == "cookie" || lowerName == "set-cookie" || lowerName == "x-api-key" {
			values[name] = "[REDACTED]"
			continue
		}
		values[name] = logdelivery.RedactValue(entries, name, secrets)
	}
	return values
}

func formatDebugBody(body []byte, contentType string, secrets []string, truncated bool) string {
	if truncated {
		return "[omitted: body exceeds configured limit]"
	}
	if len(body) == 0 {
		return ""
	}
	mediaType, _, _ := mime.ParseMediaType(contentType)
	if mediaType == "application/x-www-form-urlencoded" {
		values, err := url.ParseQuery(string(body))
		if err == nil {
			data := make(map[string]any, len(values))
			for key, values := range values {
				data[key] = values
			}
			if encoded, err := json.Marshal(logdelivery.RedactValue(data, "body", secrets)); err == nil {
				return string(encoded)
			}
		}
	}
	if mediaType == "application/json" || strings.HasSuffix(mediaType, "+json") {
		var data any
		if json.Unmarshal(body, &data) == nil {
			if encoded, err := json.Marshal(logdelivery.RedactValue(data, "body", secrets)); err == nil {
				return string(encoded)
			}
		}
	}
	return logdelivery.RedactText(string(body), secrets)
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
