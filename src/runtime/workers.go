package runtime

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/webappsgo/usenexus/src/server"
	"github.com/webappsgo/usenexus/src/updater"
)

func waitForRuntimeWorkers(ctx context.Context, workers ...<-chan struct{}) error {
	for _, worker := range workers {
		select {
		case <-worker:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

func runRestoreAfterDrain(ctx context.Context, job server.RestoreJob, stopWriters, waitWriters func(context.Context) error, restartSelf func() error) error {
	if err := stopWriters(ctx); err != nil {
		return &updater.ExitError{Code: 75, Err: fmt.Errorf("stop scheduled writers before restore: %w", err)}
	}
	if err := waitWriters(ctx); err != nil {
		return &updater.ExitError{Code: 75, Err: fmt.Errorf("wait for background writers before restore: %w", err)}
	}
	if job == nil {
		return &updater.ExitError{Code: 75, Err: errors.New("restore job is unavailable")}
	}
	restoreCtx, cancelRestore := context.WithTimeout(context.Background(), 2*time.Hour)
	defer cancelRestore()
	if err := job(restoreCtx); err != nil {
		return &updater.ExitError{Code: 75, Err: fmt.Errorf("restore failed; restart to recover the original server state: %w", err)}
	}
	if restartSelf == nil {
		return &updater.ExitError{Code: 75, Err: errors.New("verified backup restored, but process restart is unavailable")}
	}
	if err := restartSelf(); err != nil {
		return &updater.ExitError{Code: 75, Err: fmt.Errorf("verified backup restored, but process restart failed: %w", err)}
	}
	return nil
}
