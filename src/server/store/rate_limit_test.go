package store

import (
	"context"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestAllowRateLimitUsesSlidingWindow(t *testing.T) {
	ctx := context.Background()
	data, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := data.Close(); err != nil {
			t.Errorf("close rate limit store: %v", err)
		}
	})

	start := time.Unix(1_800_000_000, 0)
	for request := 1; request <= 2; request++ {
		allowed, _, err := data.AllowRateLimit(ctx, "test:client", 2, time.Minute, start)
		if err != nil || !allowed {
			t.Fatalf("request %d allowed=%v err=%v", request, allowed, err)
		}
	}
	allowed, retry, err := data.AllowRateLimit(ctx, "test:client", 2, time.Minute, start)
	if err != nil || allowed || retry != time.Minute {
		data.hotRateLimitMu.Lock()
		counter := data.hotRateLimits["test:client"]
		data.hotRateLimitMu.Unlock()
		t.Fatalf("third request allowed=%v retry=%s counter=%+v err=%v", allowed, retry, counter, err)
	}
	allowed, _, err = data.AllowRateLimit(ctx, "test:client", 2, time.Minute, start.Add(2*time.Minute))
	if err != nil || !allowed {
		t.Fatalf("request after expired window allowed=%v err=%v", allowed, err)
	}
	allowed, _, err = data.AllowRateLimit(ctx, "test:other", 1, time.Minute, start)
	if err != nil || !allowed {
		t.Fatalf("independent key allowed=%v err=%v", allowed, err)
	}
}

func TestAllowRateLimitSerializesConcurrentRequestsPerKey(t *testing.T) {
	ctx := context.Background()
	data, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := data.Close(); err != nil {
			t.Errorf("close rate limit store: %v", err)
		}
	})

	const requests = 40
	start := time.Unix(1_800_000_000, 0)
	var wait sync.WaitGroup
	failures := make(chan error, requests)
	for range requests {
		wait.Add(1)
		go func() {
			defer wait.Done()
			allowed, _, err := data.AllowRateLimit(ctx, "test:concurrent", requests, time.Minute, start)
			if err != nil {
				failures <- err
			} else if !allowed {
				failures <- fmt.Errorf("request unexpectedly denied")
			}
		}()
	}
	wait.Wait()
	close(failures)
	for err := range failures {
		t.Fatal(err)
	}
}

func TestCheckRateLimitBlocksWithoutCountingAndExpires(t *testing.T) {
	ctx := context.Background()
	data, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := data.Close(); err != nil {
			t.Errorf("close rate limit store: %v", err)
		}
	})
	start := time.Unix(1_800_000_000, 0)
	allowed, _, err := data.CheckRateLimit(ctx, "test:auth-failure", 2, time.Minute, start)
	if err != nil || !allowed {
		t.Fatalf("empty counter allowed=%v err=%v", allowed, err)
	}
	for range 2 {
		if _, _, err := data.AllowRateLimit(ctx, "test:auth-failure", 2, time.Minute, start); err != nil {
			t.Fatal(err)
		}
	}
	allowed, retry, err := data.CheckRateLimit(ctx, "test:auth-failure", 2, time.Minute, start)
	if err != nil || allowed || retry != time.Minute {
		t.Fatalf("full counter allowed=%v retry=%s err=%v", allowed, retry, err)
	}
	allowed, _, err = data.CheckRateLimit(ctx, "test:auth-failure", 2, time.Minute, start.Add(2*time.Minute))
	if err != nil || !allowed {
		t.Fatalf("expired counter allowed=%v err=%v", allowed, err)
	}
}

func TestRateLimitCountersFlushAndReload(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "db")
	data, err := Open(ctx, "sqlite", "", dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	if allowed, _, err := data.AllowRateLimit(ctx, "test:durable", 3, time.Minute, now); err != nil || !allowed {
		t.Fatalf("request allowed=%v err=%v", allowed, err)
	}
	var count int
	if err := data.serverRead().QueryRowContext(ctx, `SELECT COUNT(*) FROM rate_limits WHERE key = ?`, "test:durable").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("counter was written before flush; rows=%d", count)
	}
	if err := data.FlushRateLimitCounters(ctx); err != nil {
		t.Fatal(err)
	}
	if err := data.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(ctx, "sqlite", "", dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := reopened.Close(); err != nil {
			t.Errorf("close reopened rate limit store: %v", err)
		}
	})
	allowed, _, err := reopened.CheckRateLimit(ctx, "test:durable", 1, time.Minute, now)
	if err != nil || allowed {
		t.Fatalf("reloaded counter allowed=%v err=%v", allowed, err)
	}
}
