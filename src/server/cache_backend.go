package server

import (
	"context"
	"errors"
	"time"

	"github.com/webappsgo/usenexus/src/server/store"
)

// RateLimiter defines the atomic rate-limit operations used by HTTP middleware.
type RateLimiter interface {
	AllowRateLimit(context.Context, string, int, time.Duration, time.Time) (bool, time.Duration, error)
	CheckRateLimit(context.Context, string, int, time.Duration, time.Time) (bool, time.Duration, error)
}

// CacheBackend combines cache health, lifecycle, and optional distributed limiting.
type CacheBackend interface {
	RateLimiter
	IsExternal() bool
	Probe(context.Context) error
	Close() error
}

// SetCacheBackend installs the configured cache and its optional distributed limiter.
func (a *App) SetCacheBackend(backend CacheBackend) {
	a.cacheMu.Lock()
	a.cacheBackend = backend
	a.cacheFallback = false
	a.cacheWarned = false
	if backend != nil && backend.IsExternal() {
		a.rateLimiter = backend
	} else {
		a.rateLimiter = a.Store
	}
	a.cacheMu.Unlock()
	if a.healthRegistry == nil {
		return
	}
	if backend == nil {
		a.healthRegistry.set("cache", "ok")
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	a.healthRegistry.set("cache", a.cacheHealthCheck(ctx))
}

func (a *App) activeRateLimiter() (RateLimiter, bool) {
	a.cacheMu.RLock()
	defer a.cacheMu.RUnlock()
	if a.cacheBackend != nil && a.cacheBackend.IsExternal() {
		if a.cacheFallback || a.rateLimiter == nil {
			return a.Store, false
		}
		return a.rateLimiter, true
	}
	if a.rateLimiter != nil {
		return a.rateLimiter, false
	}
	return a.Store, false
}

func (a *App) allowRateLimit(ctx context.Context, key string, limit int, window time.Duration, now time.Time) (bool, time.Duration, error) {
	limiter, external := a.activeRateLimiter()
	if limiter == nil {
		return false, 0, errors.New("rate-limit backend is unavailable")
	}
	allowed, retry, err := limiter.AllowRateLimit(ctx, key, limit, window, now)
	if err == nil {
		if external {
			a.setCacheFallback(false)
		}
		return allowed, retry, nil
	}
	if !external || limiter == a.Store {
		return false, 0, err
	}
	a.setCacheFallback(true)
	if a.Store == nil {
		return false, 0, errors.New("local rate-limit fallback is unavailable")
	}
	return a.Store.AllowRateLimit(ctx, key, limit, window, now)
}

func (a *App) checkRateLimitBackend(ctx context.Context, key string, limit int, window time.Duration, now time.Time) (bool, time.Duration, error) {
	limiter, external := a.activeRateLimiter()
	if limiter == nil {
		return false, 0, errors.New("rate-limit backend is unavailable")
	}
	allowed, retry, err := limiter.CheckRateLimit(ctx, key, limit, window, now)
	if err == nil {
		if external {
			a.setCacheFallback(false)
		}
		return allowed, retry, nil
	}
	if !external || limiter == a.Store {
		return false, 0, err
	}
	a.setCacheFallback(true)
	if a.Store == nil {
		return false, 0, errors.New("local rate-limit fallback is unavailable")
	}
	return a.Store.CheckRateLimit(ctx, key, limit, window, now)
}

func (a *App) setCacheFallback(fallback bool) {
	a.cacheMu.Lock()
	changed := a.cacheFallback != fallback
	a.cacheFallback = fallback
	shouldWarn := fallback && !a.cacheWarned
	if shouldWarn {
		a.cacheWarned = true
	}
	if !fallback {
		a.cacheWarned = false
	}
	a.cacheMu.Unlock()
	if shouldWarn && a.Logger != nil {
		a.Logger.Warn("configured cache is unavailable; using local rate-limit counters")
	}
	if a.healthRegistry != nil && (changed || fallback) {
		if fallback {
			a.healthRegistry.set("cache", "error")
		} else {
			a.healthRegistry.set("cache", "ok")
		}
	}
}

func (a *App) cacheFallbackActive() bool {
	a.cacheMu.RLock()
	defer a.cacheMu.RUnlock()
	return a.cacheFallback
}

func (a *App) cacheHealthCheck(ctx context.Context) string {
	a.cacheMu.RLock()
	backend := a.cacheBackend
	a.cacheMu.RUnlock()
	if backend == nil {
		return "ok"
	}
	if err := backend.Probe(ctx); err != nil {
		if backend.IsExternal() {
			a.setCacheFallback(true)
		}
		return "error"
	}
	if backend.IsExternal() {
		a.setCacheFallback(false)
	}
	return "ok"
}

func (a *App) cacheFallbackFeature() cacheFeature {
	return cacheFeature{Fallback: a.cacheFallbackActive()}
}

// CloseCache releases the configured cache client's connections.
func (a *App) CloseCache() error {
	a.cacheMu.RLock()
	backend := a.cacheBackend
	a.cacheMu.RUnlock()
	if backend == nil {
		return nil
	}
	return backend.Close()
}

var _ RateLimiter = (*store.Store)(nil)
