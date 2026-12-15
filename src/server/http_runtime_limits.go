package server

import (
	"net/http"
	"runtime"

	"github.com/go-chi/chi/v5/middleware"
	"github.com/webappsgo/usenexus/src/config"
)

func (a *App) httpRuntimeLimitsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		settings := a.configSnapshot()
		limit := config.EffectiveMaxActiveRequests(settings.Server.Limits.MaxActiveRequests, runtime.NumCPU())
		for {
			active := a.activeRequests.Load()
			if active >= int64(limit) {
				w.Header().Set("Retry-After", "1")
				http.Error(w, "server is busy", http.StatusServiceUnavailable)
				return
			}
			if a.activeRequests.CompareAndSwap(active, active+1) {
				break
			}
		}
		defer a.activeRequests.Add(-1)

		maxBytes, err := config.ParseByteSize(settings.Server.Limits.MaxBodySize)
		if err != nil {
			maxBytes = 10 << 20
		}
		if r.ContentLength > maxBytes {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		if r.Body != nil && r.Body != http.NoBody {
			r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
		}
		next.ServeHTTP(w, r)
	})
}

func (a *App) responseCompressionMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		settings := a.configSnapshot().Server.Compression
		if !settings.Enabled {
			next.ServeHTTP(w, r)
			return
		}
		middleware.Compress(settings.Level, settings.Types...)(next).ServeHTTP(w, r)
	})
}
