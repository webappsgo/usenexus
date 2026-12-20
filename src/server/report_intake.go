package server

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
)

const (
	publicReportLimit       = 64 << 10
	publicReportBurst       = 10
	publicReportRate        = 1.0
	publicReportBucketLimit = 8192
)

var publicReportNames = [...]string{"csp", "nel", "default", "deprecation", "intervention", "crash", "error"}

type reportTokenBucket struct {
	tokens  float64
	updated time.Time
}

var reportSecretPath = regexp.MustCompile(`/[A-Za-z0-9_-]{32,}`)
var reportInternalAddress = regexp.MustCompile(`(?:10\.|172\.(?:1[6-9]|2[0-9]|3[01])\.|192\.168\.|127\.|169\.254\.)[0-9.]+`)
var reportAbsolutePath = regexp.MustCompile(`(?:[A-Za-z]:)?/[A-Za-z0-9._/-]+`)
var reportURLPattern = regexp.MustCompile(`https?://[^\s"'<>]+`)

func isPublicReportRequest(r *http.Request) bool {
	parts := strings.Split(r.URL.Path, "/")
	return r.Method == http.MethodPost && len(parts) == 6 && parts[1] == "api" && parts[2] != "" && parts[3] == "server" && parts[4] == "reports" && parts[5] != ""
}

func (a *App) publicReportRateLimit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := a.clientIP(r)
		now := time.Now()
		burst := a.configSnapshot().Web.Reports.RateLimitPerIPBurst
		if burst < 1 {
			burst = publicReportBurst
		}
		ratePerSecond := float64(a.configSnapshot().Web.Reports.RateLimitPerMinute) / 60
		if ratePerSecond <= 0 {
			ratePerSecond = publicReportRate / 60
		}
		a.reportLimitMu.Lock()
		if a.reportBuckets == nil {
			a.reportBuckets = make(map[string]reportTokenBucket)
		}
		if len(a.reportBuckets) >= publicReportBucketLimit/2 {
			for identity, existing := range a.reportBuckets {
				if now.Sub(existing.updated) > 10*time.Minute {
					delete(a.reportBuckets, identity)
				}
			}
		}
		bucket, exists := a.reportBuckets[ip]
		if !exists && len(a.reportBuckets) >= publicReportBucketLimit {
			a.reportLimitMu.Unlock()
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		if !exists {
			bucket = reportTokenBucket{tokens: float64(burst), updated: now}
		}
		if elapsed := now.Sub(bucket.updated).Seconds(); elapsed > 0 {
			bucket.tokens += elapsed * ratePerSecond
			if bucket.tokens > float64(burst) {
				bucket.tokens = float64(burst)
			}
			bucket.updated = now
		}
		allowed := bucket.tokens >= 1
		if allowed {
			bucket.tokens--
		}
		a.reportBuckets[ip] = bucket
		a.reportLimitMu.Unlock()
		if !allowed {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (a *App) publicReportAPI(w http.ResponseWriter, r *http.Request) {
	a.handlePublicReportAPI(w, r, chi.URLParam(r, "name"))
}

func (a *App) publicReportAPIFor(name string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		a.handlePublicReportAPI(w, r, name)
	}
}

func (a *App) handlePublicReportAPI(w http.ResponseWriter, r *http.Request, name string) {
	if !validPublicReportName(name) {
		http.NotFound(w, r)
		return
	}
	if !a.configSnapshot().Web.CSP.ReportsEnabled {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	mediaType, _, err := mimeType(r.Header.Get("Content-Type"))
	if err != nil || !validPublicReportMediaType(name, mediaType) {
		http.Error(w, "Unsupported report content type.", http.StatusUnsupportedMediaType)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, publicReportLimit)
	decoder := newRequestJSONDecoder(r.Body)
	decoder.UseNumber()
	var raw any
	if err := decoder.Decode(&raw); err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid report body.")
		return
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid report body.")
		return
	}
	reports, ok := reportItems(name, mediaType, raw)
	if !ok || len(reports) == 0 || len(reports) > 20 {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid report body.")
		return
	}
	if name == "csp" && !reportIsSampled(a.configSnapshot().Web.CSP.ReportsSampleRate) {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if name == "nel" && !reportIsSampled(a.configSnapshot().Web.Headers.NEL.SampleRate) {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	logName := "server.log"
	if name == "csp" || name == "nel" || name == "error" {
		logName = "security.log"
	}
	clientIP := a.hashedReportIP(a.clientIP(r), time.Now())
	userAgent := r.UserAgent()
	for _, report := range reports {
		entry := map[string]any{
			"timestamp":  time.Now().UTC().Format(time.RFC3339Nano),
			"type":       name,
			"source_ip":  clientIP,
			"user_agent": userAgent,
			"report":     sanitizePublicReport(name, report),
		}
		if err := a.appendPublicReportLog(logName, entry); err != nil {
			a.internalError(w, r, err)
			return
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func validPublicReportName(name string) bool {
	for _, allowed := range publicReportNames {
		if name == allowed {
			return true
		}
	}
	return false
}

func reportIsSampled(rate float64) bool {
	if rate >= 1 {
		return true
	}
	if rate <= 0 {
		return false
	}
	var sample [8]byte
	if _, err := rand.Read(sample[:]); err != nil {
		return false
	}
	return float64(binary.BigEndian.Uint64(sample[:]))/float64(^uint64(0)) < rate
}

func validPublicReportMediaType(name, mediaType string) bool {
	if name == "csp" {
		return mediaType == "application/csp-report" || mediaType == "application/reports+json"
	}
	if name == "error" {
		return mediaType == "application/json"
	}
	return mediaType == "application/reports+json"
}

func mimeType(value string) (string, map[string]string, error) {
	mediaType, params, err := mime.ParseMediaType(value)
	if err != nil {
		return "", nil, err
	}
	return strings.ToLower(mediaType), params, nil
}

func reportItems(name, mediaType string, raw any) ([]map[string]any, bool) {
	if mediaType == "application/reports+json" {
		items, ok := raw.([]any)
		if !ok {
			return nil, false
		}
		reports := make([]map[string]any, 0, len(items))
		for _, item := range items {
			entry, ok := item.(map[string]any)
			if !ok {
				return nil, false
			}
			reports = append(reports, entry)
		}
		return reports, true
	}
	entry, ok := raw.(map[string]any)
	if !ok {
		return nil, false
	}
	if name == "csp" {
		if legacy, ok := entry["csp-report"].(map[string]any); ok {
			return []map[string]any{legacy}, true
		}
	}
	return []map[string]any{entry}, true
}

func sanitizePublicReport(name string, report map[string]any) map[string]any {
	allowed := map[string]map[string]bool{
		"csp":          stringSet("age", "type", "url", "user_agent", "body", "document-uri", "referrer", "blocked-uri", "violated-directive", "effective-directive", "original-policy", "disposition", "status-code", "script-sample", "source-file", "line-number", "column-number"),
		"nel":          stringSet("age", "type", "url", "user_agent", "body"),
		"error":        stringSet("message", "source", "lineno", "colno", "stack"),
		"deprecation":  stringSet("age", "type", "url", "user_agent", "body"),
		"intervention": stringSet("age", "type", "url", "user_agent", "body"),
		"crash":        stringSet("age", "type", "url", "user_agent", "body"),
		"default":      stringSet("age", "type", "url", "user_agent", "body"),
	}[name]
	sanitized := make(map[string]any, len(allowed))
	for key, value := range report {
		if !allowed[key] {
			continue
		}
		if key == "body" {
			if body, ok := value.(map[string]any); ok {
				sanitized[key] = sanitizeReportBody(name, body)
			}
			continue
		}
		if key == "url" || key == "document-uri" || key == "referrer" || key == "blocked-uri" || key == "source-file" || key == "source" {
			if text, ok := value.(string); ok {
				sanitized[key] = sanitizeReportURL(text)
			}
			continue
		}
		if text, ok := value.(string); ok {
			sanitized[key] = sanitizeReportText(text, 200)
		} else if number, ok := value.(json.Number); ok {
			sanitized[key] = number
		} else if key == "age" || key == "status-code" || key == "line-number" || key == "column-number" || key == "lineno" || key == "colno" {
			if value == nil {
				sanitized[key] = nil
			}
		}
	}
	return sanitized
}

func sanitizeReportBody(name string, body map[string]any) map[string]any {
	allowed := stringSet("referrer", "protocol", "method", "status_code", "elapsed_time", "phase", "sampling_fraction", "server_ip", "message", "id", "anticipatedRemoval", "sourceFile", "lineNumber", "reason", "lineno", "colno", "stack", "source")
	if name == "csp" {
		allowed = stringSet("document-uri", "referrer", "blocked-uri", "violated-directive", "effective-directive", "original-policy", "disposition", "status-code", "script-sample", "source-file", "line-number", "column-number")
	}
	if name == "error" {
		allowed = stringSet("message", "source", "lineno", "colno", "stack")
	}
	sanitized := make(map[string]any, len(allowed))
	for key, value := range body {
		if !allowed[key] {
			continue
		}
		if text, ok := value.(string); ok {
			switch key {
			case "stack":
				sanitized[key] = sanitizeReportStack(text)
			case "url", "source", "sourceFile", "document-uri", "referrer", "blocked-uri", "source-file":
				sanitized[key] = sanitizeReportURL(text)
			default:
				sanitized[key] = sanitizeReportText(text, 200)
			}
		} else if number, ok := value.(json.Number); ok {
			sanitized[key] = number
		}
	}
	return sanitized
}

func stringSet(values ...string) map[string]bool {
	set := make(map[string]bool, len(values))
	for _, value := range values {
		set[value] = true
	}
	return set
}

func sanitizeReportURL(value string) string {
	parsed, err := url.Parse(value)
	if err == nil && parsed.IsAbs() {
		parsed.RawQuery = ""
		parsed.ForceQuery = false
		parsed.Fragment = ""
		value = parsed.String()
	} else if strings.Contains(value, "?") {
		value = strings.SplitN(value, "?", 2)[0]
	}
	value = reportSecretPath.ReplaceAllString(value, "/[redacted]")
	value = reportInternalAddress.ReplaceAllString(value, "[redacted]")
	return truncateReportText(value, 256)
}

func sanitizeReportText(value string, max int) string {
	value = reportURLPattern.ReplaceAllStringFunc(value, sanitizeReportURL)
	value = reportInternalAddress.ReplaceAllString(value, "[redacted]")
	value = reportAbsolutePath.ReplaceAllStringFunc(value, func(path string) string {
		if strings.Contains(path, "://") {
			return path
		}
		return "[redacted]/" + filepath.Base(path)
	})
	return truncateReportText(value, max)
}

func truncateReportText(value string, max int) string {
	runes := []rune(value)
	if len(runes) > max {
		value = string(runes[:max])
	}
	return value
}

func sanitizeReportStack(value string) string {
	value = reportAbsolutePath.ReplaceAllStringFunc(value, func(path string) string {
		return filepath.Base(path)
	})
	return sanitizeReportText(value, 2048)
}

func (a *App) hashedReportIP(ip string, now time.Time) string {
	if !a.configSnapshot().Server.Privacy.HashReportIPs {
		return ip
	}
	if len(a.installationSecret()) == 0 {
		return ""
	}
	day := now.UTC().Format("2006-01-02")
	mac := hmac.New(sha256.New, a.installationSecret())
	_, _ = io.WriteString(mac, day+"\x00"+ip)
	return hex.EncodeToString(mac.Sum(nil))
}

func (a *App) appendPublicReportLog(name string, entry map[string]any) (resultErr error) {
	if a.LogDir == "" {
		return errors.New("public report log directory is not configured")
	}
	data, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	file, err := os.OpenFile(filepath.Join(a.LogDir, name), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer func() {
		if err := file.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close public report log: %w", err))
		}
	}()
	if err := file.Chmod(0600); err != nil {
		return err
	}
	data = append(data, '\n')
	if _, err := file.Write(data); err != nil {
		return err
	}
	return nil
}
