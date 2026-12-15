package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestAccountLoginLockoutEscalatesExpiresAndUnlocks(t *testing.T) {
	database, err := Open(context.Background(), "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := database.Close(); err != nil {
			t.Errorf("close account lockout database: %v", err)
		}
	}()
	thresholds := AccountLockoutThresholds{SoftAttempts: 2, SoftWindow: 15 * time.Minute, SoftDuration: 15 * time.Minute, HardAttempts: 3, HardWindow: time.Hour, HardDuration: time.Hour, PermanentAttempts: 4, PermanentWindow: 24 * time.Hour}
	now := time.Now().UTC()
	for failure := 1; failure <= 2; failure++ {
		lock, active, err := database.RecordAccountLoginFailure(context.Background(), "user", "user-opaque-id", now.Add(time.Duration(failure)*time.Second), thresholds)
		if err != nil {
			t.Fatal(err)
		}
		if active != (failure == 2) || failure == 2 && lock.Permanent {
			t.Fatalf("failure %d lock = %+v, active=%t", failure, lock, active)
		}
	}
	lockedAt := now.Add(2 * time.Second)
	lock, active, err := database.AccountLoginLock(context.Background(), "user", "user-opaque-id", lockedAt)
	if err != nil || !active || lock.LockedUntil == nil {
		t.Fatalf("soft lock = %+v, active=%t, err=%v", lock, active, err)
	}
	now = lockedAt.Add(16 * time.Minute)
	if _, active, err = database.AccountLoginLock(context.Background(), "user", "user-opaque-id", now); err != nil || active {
		t.Fatalf("expired soft lock active=%t, err=%v", active, err)
	}
	lock, active, err = database.RecordAccountLoginFailure(context.Background(), "user", "user-opaque-id", now, thresholds)
	if err != nil || !active || lock.Permanent || lock.LockedUntil == nil || lock.LockedUntil.Sub(now) != time.Hour {
		t.Fatalf("hard lock = %+v, active=%t, err=%v", lock, active, err)
	}
	now = lock.LockedUntil.Add(time.Second)
	if _, active, err = database.AccountLoginLock(context.Background(), "user", "user-opaque-id", now); err != nil || active {
		t.Fatalf("expired hard lock active=%t, err=%v", active, err)
	}
	lock, active, err = database.RecordAccountLoginFailure(context.Background(), "user", "user-opaque-id", now, thresholds)
	if err != nil || !active || !lock.Permanent || lock.LockedUntil != nil {
		t.Fatalf("permanent lock = %+v, active=%t, err=%v", lock, active, err)
	}
	if changed, err := database.UnlockAccount(context.Background(), "user", "user-opaque-id"); err != nil || !changed {
		t.Fatalf("unlock changed=%t, err=%v", changed, err)
	}
	if _, active, err := database.AccountLoginLock(context.Background(), "user", "user-opaque-id", now); err != nil || active {
		t.Fatalf("lock remained after unlock: active=%t, err=%v", active, err)
	}
}
