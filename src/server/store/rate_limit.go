package store

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"time"
)

const rateLimitFlushInterval = 30 * time.Second

// RateLimitCounter is the durable snapshot for one in-memory sliding counter.
type RateLimitCounter struct {
	Key         string
	Count       int64
	Previous    int64
	WindowStart int64
	UpdatedAt   int64
}

func (s *Store) initializeRateLimits(ctx context.Context) error {
	s.hotRateLimitMu.Lock()
	s.hotRateLimits = make(map[string]RateLimitCounter)
	s.hotRateLimitMu.Unlock()
	rows, err := s.serverRead().QueryContext(ctx, `SELECT key, count, prev_count, window_start, updated_at FROM rate_limits WHERE window_start >= ?`, time.Now().Add(-48*time.Hour).Unix())
	if err != nil {
		return fmt.Errorf("load rate limit counters: %w", err)
	}
	for rows.Next() {
		var counter RateLimitCounter
		if err := rows.Scan(&counter.Key, &counter.Count, &counter.Previous, &counter.WindowStart, &counter.UpdatedAt); err != nil {
			_ = rows.Close()
			return fmt.Errorf("read rate limit counter: %w", err)
		}
		s.hotRateLimits[counter.Key] = counter
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("read rate limit counters: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close rate limit counters: %w", err)
	}
	s.rateFlushStop = make(chan struct{})
	s.rateFlushDone = make(chan struct{})
	go s.runRateLimitFlusher()
	return nil
}

func (s *Store) runRateLimitFlusher() {
	ticker := time.NewTicker(rateLimitFlushInterval)
	defer ticker.Stop()
	defer close(s.rateFlushDone)
	for {
		select {
		case <-ticker.C:
			if err := s.FlushRateLimitCounters(context.Background()); err != nil {
				slog.Warn("failed to flush rate limit counters", "error", err)
			}
		case <-s.rateFlushStop:
			return
		}
	}
}

// FlushRateLimitCounters persists a consistent snapshot in one write transaction.
func (s *Store) FlushRateLimitCounters(ctx context.Context) error {
	if s == nil || s.serverWriteDB == nil {
		return fmt.Errorf("rate limit store is unavailable")
	}
	s.hotRateLimitMu.Lock()
	snapshot := make([]RateLimitCounter, 0, len(s.hotRateLimits))
	for _, counter := range s.hotRateLimits {
		snapshot = append(snapshot, counter)
	}
	s.hotRateLimitMu.Unlock()
	if len(snapshot) == 0 {
		return nil
	}
	return s.Write(ctx, ServerOwner, func(txctx context.Context, tx WriteTx) error {
		for _, counter := range snapshot {
			result, err := tx.ExecContext(txctx, s.Bind(`UPDATE rate_limits SET count = ?, prev_count = ?, window_start = ?, updated_at = ? WHERE key = ?`), counter.Count, counter.Previous, counter.WindowStart, counter.UpdatedAt, counter.Key)
			if err != nil {
				return fmt.Errorf("update rate limit counter: %w", err)
			}
			rows, err := result.RowsAffected()
			if err != nil {
				return fmt.Errorf("check rate limit counter update: %w", err)
			}
			if rows == 0 {
				var exists int
				err := tx.QueryRowContext(txctx, s.Bind(`SELECT 1 FROM rate_limits WHERE key = ?`), counter.Key).Scan(&exists)
				if err == sql.ErrNoRows {
					if _, err := tx.ExecContext(txctx, s.Bind(`INSERT INTO rate_limits (key, count, prev_count, window_start, updated_at) VALUES (?, ?, ?, ?, ?)`), counter.Key, counter.Count, counter.Previous, counter.WindowStart, counter.UpdatedAt); err != nil {
						return fmt.Errorf("insert rate limit counter: %w", err)
					}
				} else if err != nil {
					return fmt.Errorf("check rate limit counter: %w", err)
				}
			}
		}
		_, err := tx.ExecContext(txctx, s.Bind(`DELETE FROM rate_limits WHERE window_start < ?`), time.Now().Add(-48*time.Hour).Unix())
		if err != nil {
			return fmt.Errorf("remove expired rate limit counters: %w", err)
		}
		return nil
	})
}

// AllowRateLimit records one request in memory and evaluates the two-window sliding counter.
func (s *Store) AllowRateLimit(ctx context.Context, key string, limit int, window time.Duration, now time.Time) (bool, time.Duration, error) {
	if err := s.validateRateLimit(key, limit, window); err != nil {
		return false, 0, err
	}
	unlock := s.lockRateKey(key)
	defer unlock()
	counter := s.currentRateCounter(key)
	counter.Key = key
	seconds, stamp := int64(window/time.Second), now.Unix()
	if counter.WindowStart == 0 {
		counter.WindowStart = stamp
		counter.Count = 1
	} else if stamp >= counter.WindowStart+seconds {
		steps := (stamp - counter.WindowStart) / seconds
		if steps == 1 {
			counter.Previous = counter.Count
		} else {
			counter.Previous = 0
		}
		counter.WindowStart += steps * seconds
		counter.Count = 1
	} else {
		counter.Count++
	}
	counter.UpdatedAt = stamp
	s.saveRateCounter(counter)
	return evaluateRateCounter(counter, limit, seconds, stamp, true)
}

// CheckRateLimit reports whether the next attempt is below the current limit without recording it.
func (s *Store) CheckRateLimit(ctx context.Context, key string, limit int, window time.Duration, now time.Time) (bool, time.Duration, error) {
	if err := s.validateRateLimit(key, limit, window); err != nil {
		return false, 0, err
	}
	unlock := s.lockRateKey(key)
	defer unlock()
	counter := s.currentRateCounter(key)
	counter.Key = key
	if counter.WindowStart == 0 {
		return true, 0, nil
	}
	seconds, stamp := int64(window/time.Second), now.Unix()
	if stamp >= counter.WindowStart+seconds {
		steps := (stamp - counter.WindowStart) / seconds
		if steps > 1 {
			return true, 0, nil
		}
		counter.Previous, counter.Count = counter.Count, 0
		counter.WindowStart += steps * seconds
	}
	return evaluateRateCounter(counter, limit, seconds, stamp, false)
}

func (s *Store) validateRateLimit(key string, limit int, window time.Duration) error {
	if s == nil || s.serverWriteDB == nil || key == "" || limit < 1 || window < time.Second {
		return fmt.Errorf("invalid rate limit request")
	}
	return nil
}

func (s *Store) currentRateCounter(key string) RateLimitCounter {
	s.hotRateLimitMu.Lock()
	defer s.hotRateLimitMu.Unlock()
	return s.hotRateLimits[key]
}

func (s *Store) saveRateCounter(counter RateLimitCounter) {
	s.hotRateLimitMu.Lock()
	s.hotRateLimits[counter.Key] = counter
	s.hotRateLimitMu.Unlock()
}

func evaluateRateCounter(counter RateLimitCounter, limit int, seconds, stamp int64, recorded bool) (bool, time.Duration, error) {
	elapsed := stamp - counter.WindowStart
	if elapsed < 0 {
		elapsed = 0
	}
	if elapsed > seconds {
		elapsed = seconds
	}
	weighted := float64(counter.Previous)*(1-float64(elapsed)/float64(seconds)) + float64(counter.Count)
	if (!recorded && weighted < float64(limit)) || (recorded && weighted <= float64(limit)) {
		return true, 0, nil
	}
	retry := time.Duration(seconds-elapsed) * time.Second
	if retry < time.Second {
		retry = time.Second
	}
	return false, retry, nil
}

func (s *Store) stopRateLimitFlusher() error {
	if s == nil || s.rateFlushStop == nil || s.rateFlushDone == nil {
		return nil
	}
	s.rateFlushOnce.Do(func() { close(s.rateFlushStop) })
	<-s.rateFlushDone
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return s.FlushRateLimitCounters(ctx)
}

func (s *Store) lockRateKey(key string) func() {
	s.rateMu.Lock()
	if s.rateLocks == nil {
		s.rateLocks = make(map[string]*rateLimitLock)
	}
	lock := s.rateLocks[key]
	if lock == nil {
		lock = &rateLimitLock{}
		s.rateLocks[key] = lock
	}
	lock.refs++
	s.rateMu.Unlock()
	lock.mu.Lock()
	return func() {
		lock.mu.Unlock()
		s.rateMu.Lock()
		lock.refs--
		if lock.refs == 0 {
			delete(s.rateLocks, key)
		}
		s.rateMu.Unlock()
	}
}
