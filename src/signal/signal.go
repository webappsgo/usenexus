// Package signal handles platform-specific process shutdown and maintenance signals.
package signal

import (
	"context"
	"os"
)

// Callbacks contains actions performed for non-termination signals.
type Callbacks struct {
	ReopenLogs func()
	DumpStatus func()
	Shutdown   func(os.Signal)
}

// NotifyContext returns a context canceled by a graceful shutdown signal.
// ReopenLogs and DumpStatus handle the corresponding Unix-only signals.
func NotifyContext(parent context.Context, callbacks Callbacks) (context.Context, func()) {
	ctx, cancel := context.WithCancel(parent)
	stop := notify(ctx, cancel, callbacks)
	return ctx, func() {
		stop()
		cancel()
	}
}

// KillProcess sends a graceful termination signal when supported. Windows
// terminates the process immediately because it has no catchable kill signal.
func KillProcess(pid int, graceful bool) error {
	process, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	return killProcess(process, graceful)
}
