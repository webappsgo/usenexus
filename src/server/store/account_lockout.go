package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

type AccountLoginLock struct {
	Kind        string     `json:"kind"`
	ID          string     `json:"id"`
	LockedUntil *time.Time `json:"locked_until"`
	Permanent   bool       `json:"permanent,omitempty"`
}

type AccountLockoutThresholds struct {
	SoftAttempts      int
	SoftWindow        time.Duration
	SoftDuration      time.Duration
	HardAttempts      int
	HardWindow        time.Duration
	HardDuration      time.Duration
	PermanentAttempts int
	PermanentWindow   time.Duration
}

func (s *Store) AccountLoginLock(ctx context.Context, kind, accountID string, now time.Time) (AccountLoginLock, bool, error) {
	if !validAccountLockKind(kind) || accountID == "" {
		return AccountLoginLock{}, false, errors.New("invalid account lock identity")
	}
	var lock AccountLoginLock
	var lockedUntil sql.NullTime
	var permanent int
	err := s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT kind, account_id, locked_until, permanent FROM account_login_locks WHERE kind = ? AND account_id = ?`), kind, accountID).Scan(&lock.Kind, &lock.ID, &lockedUntil, &permanent)
	if errors.Is(err, sql.ErrNoRows) {
		return AccountLoginLock{}, false, nil
	}
	if err != nil {
		return AccountLoginLock{}, false, fmt.Errorf("read account login lock: %w", err)
	}
	lock.Permanent = permanent != 0
	if lockedUntil.Valid {
		value := lockedUntil.Time.UTC()
		lock.LockedUntil = &value
	}
	if lock.Permanent || lock.LockedUntil != nil && lock.LockedUntil.After(now) {
		return lock, true, nil
	}
	if err := s.clearExpiredAccountLoginLock(ctx, kind, accountID, now); err != nil {
		return AccountLoginLock{}, false, err
	}
	return AccountLoginLock{}, false, nil
}

func (s *Store) RecordAccountLoginFailure(ctx context.Context, kind, accountID string, now time.Time, thresholds AccountLockoutThresholds) (AccountLoginLock, bool, error) {
	if !validAccountLockKind(kind) || accountID == "" || thresholds.SoftAttempts < 1 || thresholds.HardAttempts <= thresholds.SoftAttempts || thresholds.PermanentAttempts <= thresholds.HardAttempts || thresholds.SoftWindow <= 0 || thresholds.HardWindow <= 0 || thresholds.PermanentWindow <= 0 {
		return AccountLoginLock{}, false, errors.New("invalid account lockout input")
	}
	tx, err := s.beginWrite(ctx, UsersOwner)
	if err != nil {
		return AccountLoginLock{}, false, fmt.Errorf("begin account login failure: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var permanent int
	var existingUntil sql.NullTime
	err = tx.QueryRowContext(ctx, s.Bind(`SELECT permanent, locked_until FROM account_login_locks WHERE kind = ? AND account_id = ?`), kind, accountID).Scan(&permanent, &existingUntil)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return AccountLoginLock{}, false, fmt.Errorf("read account login lock: %w", err)
	}
	if err == nil && (permanent != 0 || existingUntil.Valid && existingUntil.Time.After(now)) {
		lock := AccountLoginLock{Kind: kind, ID: accountID, Permanent: permanent != 0}
		if existingUntil.Valid {
			value := existingUntil.Time.UTC()
			lock.LockedUntil = &value
		}
		return lock, true, tx.Commit()
	}
	if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM account_login_locks WHERE kind = ? AND account_id = ?`), kind, accountID); err != nil {
		return AccountLoginLock{}, false, fmt.Errorf("clear expired account login lock: %w", err)
	}
	if _, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO account_login_failures (kind, account_id, failed_at) VALUES (?, ?, ?)`), kind, accountID, now.UTC()); err != nil {
		return AccountLoginLock{}, false, fmt.Errorf("record account login failure: %w", err)
	}
	if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM account_login_failures WHERE kind = ? AND account_id = ? AND failed_at < ?`), kind, accountID, now.Add(-thresholds.PermanentWindow).UTC()); err != nil {
		return AccountLoginLock{}, false, fmt.Errorf("prune account login failures: %w", err)
	}
	var count int
	var until time.Time
	lock := AccountLoginLock{Kind: kind, ID: accountID}
	if err := tx.QueryRowContext(ctx, s.Bind(`SELECT COUNT(*) FROM account_login_failures WHERE kind = ? AND account_id = ? AND failed_at >= ?`), kind, accountID, now.Add(-thresholds.PermanentWindow).UTC()).Scan(&count); err != nil {
		return AccountLoginLock{}, false, fmt.Errorf("count permanent lock failures: %w", err)
	}
	if count >= thresholds.PermanentAttempts {
		lock.Permanent = true
	}
	var duration time.Duration
	if !lock.Permanent {
		if err := tx.QueryRowContext(ctx, s.Bind(`SELECT COUNT(*) FROM account_login_failures WHERE kind = ? AND account_id = ? AND failed_at >= ?`), kind, accountID, now.Add(-thresholds.HardWindow).UTC()).Scan(&count); err != nil {
			return AccountLoginLock{}, false, fmt.Errorf("count hard lock failures: %w", err)
		}
		if count >= thresholds.HardAttempts {
			duration = thresholds.HardDuration
		} else {
			if err := tx.QueryRowContext(ctx, s.Bind(`SELECT COUNT(*) FROM account_login_failures WHERE kind = ? AND account_id = ? AND failed_at >= ?`), kind, accountID, now.Add(-thresholds.SoftWindow).UTC()).Scan(&count); err != nil {
				return AccountLoginLock{}, false, fmt.Errorf("count soft lock failures: %w", err)
			}
			if count >= thresholds.SoftAttempts {
				duration = thresholds.SoftDuration
			}
		}
	}
	if lock.Permanent {
		if _, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO account_login_locks (kind, account_id, permanent, updated_at) VALUES (?, ?, 1, ?)`), kind, accountID, now.UTC()); err != nil {
			return AccountLoginLock{}, false, fmt.Errorf("save permanent account lock: %w", err)
		}
	} else if duration > 0 {
		until = now.Add(duration).UTC()
		lock.LockedUntil = &until
		if _, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO account_login_locks (kind, account_id, locked_until, permanent, updated_at) VALUES (?, ?, ?, 0, ?)`), kind, accountID, until, now.UTC()); err != nil {
			return AccountLoginLock{}, false, fmt.Errorf("save account lock: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return AccountLoginLock{}, false, fmt.Errorf("commit account login failure: %w", err)
	}
	return lock, lock.Permanent || lock.LockedUntil != nil, nil
}

func (s *Store) ClearAccountLoginFailures(ctx context.Context, kind, accountID string) error {
	if !validAccountLockKind(kind) || accountID == "" {
		return errors.New("invalid account lock identity")
	}
	tx, err := s.beginWrite(ctx, UsersOwner)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, statement := range []string{`DELETE FROM account_login_failures WHERE kind = ? AND account_id = ?`, `DELETE FROM account_login_locks WHERE kind = ? AND account_id = ?`} {
		if _, err = tx.ExecContext(ctx, s.Bind(statement), kind, accountID); err != nil {
			return fmt.Errorf("clear account login failures: %w", err)
		}
	}
	return tx.Commit()
}

func (s *Store) ListAccountLoginLocks(ctx context.Context, now time.Time) ([]AccountLoginLock, error) {
	rows, err := s.usersRead().QueryContext(ctx, s.Bind(`SELECT kind, account_id, locked_until, permanent FROM account_login_locks WHERE permanent = 1 OR locked_until > ? ORDER BY updated_at DESC`), now.UTC())
	if err != nil {
		return nil, fmt.Errorf("list account login locks: %w", err)
	}
	defer func() { _ = rows.Close() }()
	locks := make([]AccountLoginLock, 0)
	for rows.Next() {
		var lock AccountLoginLock
		var until sql.NullTime
		var permanent int
		if err := rows.Scan(&lock.Kind, &lock.ID, &until, &permanent); err != nil {
			return nil, err
		}
		lock.Permanent = permanent != 0
		if until.Valid {
			value := until.Time.UTC()
			lock.LockedUntil = &value
		}
		locks = append(locks, lock)
	}
	return locks, rows.Err()
}

func (s *Store) UnlockAccount(ctx context.Context, kind, accountID string) (bool, error) {
	if !validAccountLockKind(kind) || accountID == "" {
		return false, errors.New("invalid account lock identity")
	}
	tx, err := s.beginWrite(ctx, UsersOwner)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	result, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM account_login_locks WHERE kind = ? AND account_id = ?`), kind, accountID)
	if err != nil {
		return false, fmt.Errorf("unlock account: %w", err)
	}
	count, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM account_login_failures WHERE kind = ? AND account_id = ?`), kind, accountID); err != nil {
		return false, fmt.Errorf("clear unlocked account failures: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return count > 0, nil
}

func (s *Store) clearExpiredAccountLoginLock(ctx context.Context, kind, accountID string, now time.Time) error {
	_, err := s.execWriteUsers(ctx, s.Bind(`DELETE FROM account_login_locks WHERE kind = ? AND account_id = ? AND permanent = 0 AND locked_until <= ?`), kind, accountID, now.UTC())
	if err != nil {
		return fmt.Errorf("clear expired account lock: %w", err)
	}
	return nil
}

func validAccountLockKind(kind string) bool {
	return kind == "user" || kind == "admin"
}
