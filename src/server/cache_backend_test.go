package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/store"
)

type testCacheBackend struct {
	err error
}

func (backend *testCacheBackend) IsExternal() bool { return true }

func (backend *testCacheBackend) Probe(context.Context) error { return backend.err }

func (backend *testCacheBackend) AllowRateLimit(context.Context, string, int, time.Duration, time.Time) (bool, time.Duration, error) {
	return false, 0, backend.err
}

func (backend *testCacheBackend) CheckRateLimit(context.Context, string, int, time.Duration, time.Time) (bool, time.Duration, error) {
	return false, 0, backend.err
}

func (*testCacheBackend) Close() error { return nil }

func TestExternalCacheFailureFallsBackAndRecovers(t *testing.T) {
	database, err := store.Open(context.Background(), "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	backend := &testCacheBackend{err: errors.New("cache unavailable")}
	app.SetCacheBackend(backend)

	now := time.Now()
	allowed, _, err := app.allowRateLimit(context.Background(), "test:cache-fallback", 1, time.Minute, now)
	if err != nil || !allowed {
		t.Fatalf("fallback rate limit = %t, %v; want allowed", allowed, err)
	}
	if !app.cacheFallbackActive() {
		t.Fatal("cache fallback state was not activated")
	}
	if got := app.healthRegistry.results["cache"]; got != "error" {
		t.Fatalf("cache health = %q, want error", got)
	}
	response := app.buildHealthResponse()
	if response.Status != "degraded" || !response.Features.Cache.Fallback {
		t.Fatalf("health status/features = %q/%+v, want degraded and fallback", response.Status, response.Features.Cache)
	}

	backend.err = nil
	if status := app.cacheHealthCheck(context.Background()); status != "ok" {
		t.Fatalf("cache health check = %q, want ok", status)
	}
	if app.cacheFallbackActive() {
		t.Fatal("cache fallback remained active after probe recovery")
	}
	if got := app.healthRegistry.results["cache"]; got != "ok" {
		t.Fatalf("recovered cache health = %q, want ok", got)
	}
}
