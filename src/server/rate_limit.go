package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
)

func (a *App) rateLimitMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isPublicReportRequest(r) {
			a.publicReportRateLimit(next).ServeHTTP(w, r)
			return
		}
		ip := a.clientIP(r)
		if address, err := netip.ParseAddr(ip); err == nil && a.isIPAllowlisted(address) {
			next.ServeHTTP(w, r)
			return
		}
		now := time.Now()
		settings := a.rateLimitSettings()
		failureKey := "auth_failures:ip:" + ip
		if !a.checkAuthFailureLimit(w, r, failureKey, settings.AuthFailures, now) {
			return
		}
		key := a.rateLimitIdentity(r, ip)
		globalWindow := time.Minute
		if !a.checkRateLimit(w, r, "global:"+key, settings.GlobalBurst, globalWindow, now) {
			return
		}
		className, class := a.requestRateClass(r, settings)
		if !a.checkRateLimit(w, r, "request:"+className+":"+key, class.Requests, time.Duration(class.Window)*time.Second, now) {
			return
		}
		for _, extra := range a.extraRateLimits(r, settings, key, ip) {
			if !a.checkRateLimit(w, r, extra.key, extra.limit.Requests, time.Duration(extra.limit.Window)*time.Second, now) {
				return
			}
		}
		capture := &responseStatusWriter{ResponseWriter: w}
		next.ServeHTTP(capture, r)
		if capture.statusCode == http.StatusUnauthorized {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			if _, _, err := a.allowRateLimit(ctx, failureKey, settings.AuthFailures.Requests, time.Duration(settings.AuthFailures.Window)*time.Second, time.Now()); err != nil {
				a.Logger.Error("record authentication failure", "request_id", RequestIDFromContext(r.Context()), "error", err)
			}
		}
	})
}

func (a *App) rateLimitSettings() config.RateLimitConfig {
	a.rateLimitMu.RLock()
	defer a.rateLimitMu.RUnlock()
	return a.configSnapshot().Server.RateLimit
}

func (a *App) updateRateLimitSettings(settings config.RateLimitConfig) {
	a.rateLimitMu.Lock()
	a.updateConfig(func(cfg *appConfig) { cfg.Server.RateLimit = settings })
	a.rateLimitMu.Unlock()
}

type responseStatusWriter struct {
	http.ResponseWriter
	statusCode int
}

func (w *responseStatusWriter) WriteHeader(status int) {
	if w.statusCode != 0 {
		return
	}
	w.statusCode = status
	w.ResponseWriter.WriteHeader(status)
}

func (w *responseStatusWriter) Write(body []byte) (int, error) {
	if w.statusCode == 0 {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(body)
}

func (w *responseStatusWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *responseStatusWriter) Flush() {
	if w.statusCode == 0 {
		w.WriteHeader(http.StatusOK)
	}
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

type namedRateLimit struct {
	key   string
	limit config.RateLimitClassConfig
}

func (a *App) requestRateClass(r *http.Request, settings config.RateLimitConfig) (string, config.RateLimitClassConfig) {
	if isHealthRoute(r.URL.Path) {
		return "health", settings.Health
	}
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		return "read", settings.Read
	}
	return "write", settings.Write
}

func (a *App) extraRateLimits(r *http.Request, settings config.RateLimitConfig, identity, ip string) []namedRateLimit {
	path := strings.ToLower(r.URL.Path)
	if r.Method == http.MethodPost && (path == "/server/auth/login" || strings.HasSuffix(path, "/auth/login")) {
		identifier := loginRateLimitIdentifier(r)
		key := "auth:login:ip:" + ip
		if identifier != "" {
			hash := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(identifier))))
			key += ":identifier:" + hex.EncodeToString(hash[:])
		}
		return []namedRateLimit{{key: key, limit: settings.Auth.Login}}
	}
	if r.Method == http.MethodPost && (strings.HasSuffix(path, "/auth/password/forgot") || strings.HasSuffix(path, "/auth/password/reset") || strings.HasSuffix(path, "/auth/username/forgot")) {
		return []namedRateLimit{{key: "auth:password_reset:ip:" + ip, limit: settings.Auth.PasswordReset}}
	}
	if r.Method == http.MethodPost && strings.HasSuffix(path, "/auth/register") {
		return []namedRateLimit{{key: "auth:registration:ip:" + ip, limit: settings.Auth.Registration}}
	}
	if r.Method == http.MethodPost && strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "multipart/form-data") {
		return []namedRateLimit{{key: "auth:file_upload:" + identity, limit: settings.Auth.FileUpload}}
	}
	if r.Method != http.MethodGet && (strings.Contains(path, "/tokens") || strings.Contains(path, "/restore")) {
		return []namedRateLimit{{key: "strict:" + a.rateLimitOwnerIdentity(r, ip, identity), limit: settings.Strict}}
	}
	return nil
}

func loginRateLimitIdentifier(r *http.Request) string {
	if r.Body == nil {
		return ""
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 8193))
	r.Body = io.NopCloser(strings.NewReader(string(body)))
	if err != nil || len(body) > 8192 {
		return ""
	}
	contentType := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0]))
	if contentType == "application/json" {
		var input struct {
			Identifier string `json:"identifier"`
			Username   string `json:"username"`
		}
		if json.Unmarshal(body, &input) != nil {
			return ""
		}
		if input.Identifier != "" {
			return input.Identifier
		}
		return input.Username
	}
	if contentType == "application/x-www-form-urlencoded" || contentType == "" {
		values, err := url.ParseQuery(string(body))
		if err != nil {
			return ""
		}
		if identifier := values.Get("identifier"); identifier != "" {
			return identifier
		}
		return values.Get("username")
	}
	return ""
}

func (a *App) checkRateLimit(w http.ResponseWriter, r *http.Request, key string, limit int, window time.Duration, now time.Time) bool {
	allowed, retry, err := a.allowRateLimit(r.Context(), key, limit, window, now)
	if err != nil {
		a.Logger.Error("update rate limit", "request_id", RequestIDFromContext(r.Context()), "error", err)
		http.Error(w, "Service temporarily unavailable", http.StatusServiceUnavailable)
		return false
	}
	if !allowed {
		a.Logger.Warn("rate limit hit", "request_id", RequestIDFromContext(r.Context()), "endpoint", redactedSensitivePath(r.URL.Path), "ip", a.clientIP(r), "limit", limit, "window_seconds", int(window/time.Second))
		writeRateLimitResponse(w, retry)
		return false
	}
	return true
}

func (a *App) checkAuthFailureLimit(w http.ResponseWriter, r *http.Request, key string, limit config.RateLimitClassConfig, now time.Time) bool {
	allowed, retry, err := a.checkRateLimitBackend(r.Context(), key, limit.Requests, time.Duration(limit.Window)*time.Second, now)
	if err != nil {
		a.Logger.Error("check authentication failure limit", "request_id", RequestIDFromContext(r.Context()), "error", err)
		http.Error(w, "Service temporarily unavailable", http.StatusServiceUnavailable)
		return false
	}
	if !allowed {
		a.Logger.Warn("authentication failure lockout", "request_id", RequestIDFromContext(r.Context()), "endpoint", redactedSensitivePath(r.URL.Path), "ip", a.clientIP(r), "limit", limit.Requests, "window_seconds", limit.Window)
		writeRateLimitResponse(w, retry)
		return false
	}
	return true
}

func writeRateLimitResponse(w http.ResponseWriter, retry time.Duration) {
	seconds := int(retry.Round(time.Second) / time.Second)
	if seconds < 1 {
		seconds = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(seconds))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusTooManyRequests)
	_, _ = w.Write([]byte("{\"ok\":false,\"error\":\"RATE_LIMITED\",\"message\":\"Too many requests\"}\n"))
}

func isHealthRoute(path string) bool {
	return path == "/healthz" || strings.HasSuffix(path, "/server/healthz")
}

func (a *App) rateLimitIdentity(r *http.Request, ip string) string {
	if a.Store == nil {
		return "ip:" + ip
	}
	credential := ""
	if fields := strings.Fields(r.Header.Get("Authorization")); len(fields) == 2 && strings.EqualFold(fields[0], "Bearer") {
		candidate := fields[1]
		valid := false
		hash := service.HashToken(candidate)
		if strings.HasPrefix(candidate, userTokenPrefix) {
			_, err := a.Store.UserAPITokenByHash(r.Context(), hash, time.Now())
			valid = err == nil
		}
		if strings.HasPrefix(candidate, "adm_") {
			_, err := a.Store.AdminAPITokenByHash(r.Context(), hash, time.Now())
			valid = err == nil
		}
		if !valid {
			_, err := a.Store.UserSessionByToken(r.Context(), hash, time.Now())
			valid = err == nil
		}
		if !valid {
			_, err := a.Store.SessionByToken(r.Context(), hash)
			valid = err == nil
		}
		if !valid {
			for _, token := range a.configSnapshot().Server.Metrics.Auth.Tokens {
				if token != "" && candidate == token {
					valid = true
					break
				}
			}
		}
		if valid {
			credential = candidate
		}
	}
	if credential == "" {
		if cookie, err := r.Cookie(a.userSessionCookieName()); err == nil {
			if _, err := a.Store.UserSessionByToken(r.Context(), service.HashToken(cookie.Value), time.Now()); err == nil {
				credential = cookie.Value
			}
		} else if cookie, err := r.Cookie(a.adminSessionCookieName()); err == nil {
			if session, err := a.Store.SessionByToken(r.Context(), service.HashToken(cookie.Value)); err == nil && session.ExpiresAt.After(time.Now()) {
				credential = cookie.Value
			}
		}
	}
	if credential == "" {
		return "ip:" + ip
	}
	digest := sha256.Sum256([]byte(credential))
	return "key:" + hex.EncodeToString(digest[:])
}

func (a *App) rateLimitOwnerIdentity(r *http.Request, ip, identity string) string {
	if a.Store == nil {
		return "ip:" + ip
	}
	credentials := make([]string, 0, 3)
	if fields := strings.Fields(r.Header.Get("Authorization")); len(fields) == 2 && strings.EqualFold(fields[0], "Bearer") {
		credentials = append(credentials, fields[1])
	}
	for _, name := range []string{a.userSessionCookieName(), a.adminSessionCookieName()} {
		if cookie, err := r.Cookie(name); err == nil && cookie.Value != "" {
			credentials = append(credentials, cookie.Value)
		}
	}
	for _, credential := range credentials {
		hash := service.HashToken(credential)
		if token, err := a.Store.UserAPITokenByHash(r.Context(), hash, time.Now()); err == nil {
			return "owner:user:" + token.UserID
		}
		if token, err := a.Store.AdminAPITokenByHash(r.Context(), hash, time.Now()); err == nil {
			return "owner:admin:" + token.AdminID
		}
		if session, err := a.Store.UserSessionByToken(r.Context(), hash, time.Now()); err == nil {
			return "owner:user:" + session.UserID
		}
		if session, err := a.Store.SessionByToken(r.Context(), hash); err == nil && session.ExpiresAt.After(time.Now()) {
			return "owner:admin:" + session.AdminID
		}
	}
	if strings.HasPrefix(identity, "key:") {
		return identity
	}
	return "ip:" + ip
}
