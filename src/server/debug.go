package server

import (
	"crypto/subtle"
	"encoding/json"
	"expvar"
	"fmt"
	"net/http"
	"net/http/pprof"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/logdelivery"
	"github.com/webappsgo/usenexus/src/server/store"
)

var (
	debugRequestCount    = expvar.NewInt("requests_total")
	debugRequestDuration = expvar.NewFloat("requests_duration_seconds")
	debugErrorCount      = expvar.NewInt("errors_total")
	debugStartedAt       = time.Now()
)

func init() {
	expvar.Publish("uptime_seconds", expvar.Func(func() any {
		return time.Since(debugStartedAt).Seconds()
	}))
	expvar.Publish("goroutines", expvar.Func(func() any {
		return runtime.NumGoroutine()
	}))
	expvar.Publish("memory", expvar.Func(func() any {
		var memory runtime.MemStats
		runtime.ReadMemStats(&memory)
		return map[string]uint64{
			"alloc": memory.Alloc, "total_alloc": memory.TotalAlloc, "sys": memory.Sys,
			"heap_alloc": memory.HeapAlloc, "heap_sys": memory.HeapSys,
		}
	}))
}

func recordDebugRequest(duration time.Duration, status int) {
	debugRequestCount.Add(1)
	debugRequestDuration.Add(duration.Seconds())
	if status >= http.StatusInternalServerError {
		debugErrorCount.Add(1)
	}
}

func (a *App) debugHandler(w http.ResponseWriter, r *http.Request) {
	settings := a.configSnapshot().Debug
	pprofPath := r.URL.Path == "/debug/pprof" || strings.HasPrefix(r.URL.Path, "/debug/pprof/")
	if pprofPath && !settings.Pprof || !pprofPath && r.URL.Path != "/debug" && r.URL.Path != "/debug/" && !settings.RuntimeEndpoints {
		http.NotFound(w, r)
		return
	}
	authorization := r.Header.Get("Authorization")
	provided := strings.TrimPrefix(authorization, "Bearer ")
	if strings.HasPrefix(authorization, "Bearer own_") {
		writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "An operator token is required.")
		return
	}
	operatorToken := a.operatorTokenValue()
	if operatorToken == "" || subtle.ConstantTimeCompare([]byte(provided), []byte(operatorToken)) != 1 || !strings.HasPrefix(authorization, "Bearer ") {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Operator authentication is required.")
		return
	}
	methodAllowed := r.Method == http.MethodGet || r.Method == http.MethodHead || r.URL.Path == "/debug/pprof/symbol" && r.Method == http.MethodPost
	if !methodAllowed {
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
		return
	}
	switch r.URL.Path {
	case "/debug", "/debug/":
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"status": "enabled"}})
	case "/debug/error500":
		a.renderErrorPage(w, r, http.StatusInternalServerError, "Internal server error", "The request could not be completed.")
	case "/debug/vars":
		a.debugVars(w)
	case "/debug/config":
		a.debugConfig(w)
	case "/debug/routes":
		a.debugRoutes(w)
	case "/debug/cache":
		a.cacheMu.RLock()
		backend := a.cacheBackend
		a.cacheMu.RUnlock()
		if stats, ok := backend.(interface{ Stats() map[string]any }); ok {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": stats.Stats()})
		} else {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"available": false}})
		}
	case "/debug/db":
		a.debugDatabase(w)
	case "/debug/scheduler":
		a.debugScheduler(w, r)
	case "/debug/memory":
		a.debugMemory(w)
	case "/debug/goroutines":
		a.debugGoroutines(w)
	case "/debug/components":
		a.debugComponents(w)
	default:
		a.debugPprof(w, r)
	}
}

func (a *App) renderErrorPage(w http.ResponseWriter, r *http.Request, status int, title, message string) {
	requestID := RequestIDFromContext(r.Context())
	if requestID == "" {
		requestID = w.Header().Get("X-Request-ID")
	}
	if requestID != "" {
		message += " Request ID: " + requestID
	}
	writePageWithTracking(w, r, status, title, message, nil, a.trackingScriptMarkup(r), a.trackingNoscriptMarkup(r), a)
}

func (a *App) debugVars(w http.ResponseWriter) {
	values := make(map[string]any)
	expvar.Do(func(value expvar.KeyValue) {
		if value.Key == "cmdline" {
			values[value.Key] = filepath.Base(os.Args[0])
			return
		}
		var decoded any
		if err := json.Unmarshal([]byte(value.Value.String()), &decoded); err != nil {
			decoded = value.Value.String()
		}
		values[value.Key] = decoded
	})
	values["cmdline"] = filepath.Base(os.Args[0])
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": values})
}

func (a *App) debugConfig(w http.ResponseWriter) {
	settings := a.configSnapshot()
	sanitized := logdelivery.RedactValue(settings, "config", logdelivery.SecretValues(settings))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": sanitized})
}

func (a *App) debugRoutes(w http.ResponseWriter) {
	routes := make([]map[string]string, 0)
	seen := make(map[string]struct{})
	_ = chi.Walk(a.routerSnapshot(), func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		routes = append(routes, map[string]string{"method": method, "path": route})
		seen[method+" "+route] = struct{}{}
		return nil
	})
	debugPaths := []string{
		"/debug", "/debug/vars", "/debug/config", "/debug/routes", "/debug/cache", "/debug/db",
		"/debug/scheduler", "/debug/memory", "/debug/goroutines", "/debug/components", "/debug/error500", "/debug/pprof",
		"/debug/pprof/heap", "/debug/pprof/goroutine", "/debug/pprof/allocs", "/debug/pprof/block",
		"/debug/pprof/mutex", "/debug/pprof/threadcreate", "/debug/pprof/cmdline", "/debug/pprof/profile",
		"/debug/pprof/symbol", "/debug/pprof/trace",
	}
	for _, route := range debugPaths {
		method := http.MethodGet
		if route == "/debug/pprof/symbol" {
			if _, exists := seen[http.MethodPost+" "+route]; !exists {
				routes = append(routes, map[string]string{"method": http.MethodPost, "path": route})
			}
		}
		if _, exists := seen[method+" "+route]; !exists {
			routes = append(routes, map[string]string{"method": method, "path": route})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": routes})
}

func (a *App) debugDatabase(w http.ResponseWriter) {
	if a.Store == nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"available": false}})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"available": true, "stats": a.Store.Stats(store.ServerOwner)}})
}

func (a *App) debugScheduler(w http.ResponseWriter, r *http.Request) {
	if a.Store == nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": []any{}})
		return
	}
	tasks, err := a.Store.SchedulerTasks(r.Context())
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "SERVER_ERROR", "Scheduler status is unavailable.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": tasks})
}

func (a *App) debugMemory(w http.ResponseWriter) {
	var memory runtime.MemStats
	runtime.ReadMemStats(&memory)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": memory})
}

func (a *App) debugGoroutines(w http.ResponseWriter) {
	stack := make([]byte, 1<<20)
	length := runtime.Stack(stack, true)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"count": runtime.NumGoroutine(), "summary": string(stack[:length]), "truncated": length == len(stack)}})
}

func (a *App) debugPprof(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/debug/pprof" || r.URL.Path == "/debug/pprof/" {
		r.URL.Path = "/debug/pprof/"
		pprof.Index(w, r)
		return
	}
	name := strings.TrimPrefix(r.URL.Path, "/debug/pprof/")
	switch name {
	case "cmdline":
		_, _ = fmt.Fprintln(w, filepath.Base(os.Args[0]))
	case "symbol":
		pprof.Symbol(w, r)
	case "profile":
		pprof.Profile(w, r)
	case "trace":
		pprof.Trace(w, r)
	case "allocs", "block", "goroutine", "heap", "mutex", "threadcreate":
		pprof.Handler(name).ServeHTTP(w, r)
	default:
		http.NotFound(w, r)
	}
}
