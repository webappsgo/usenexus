//go:build !windows

package signal

import (
	"context"
	"os"
	stdsignal "os/signal"
	"runtime"
	"syscall"
)

func notify(ctx context.Context, cancel context.CancelFunc, callbacks Callbacks) func() {
	shutdownSignals := []os.Signal{syscall.SIGTERM, syscall.SIGINT, syscall.SIGQUIT}
	if runtime.GOOS == "linux" {
		shutdownSignals = append(shutdownSignals, syscall.Signal(37))
	}
	sigCh := make(chan os.Signal, len(shutdownSignals)+3)
	stdsignal.Notify(sigCh, append(shutdownSignals, syscall.SIGUSR1, syscall.SIGUSR2, syscall.SIGHUP)...)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		for {
			select {
			case <-ctx.Done():
				return
			case received := <-sigCh:
				switch received {
				case syscall.SIGUSR1:
					if callbacks.ReopenLogs != nil {
						callbacks.ReopenLogs()
					}
				case syscall.SIGUSR2:
					if callbacks.DumpStatus != nil {
						callbacks.DumpStatus()
					}
				case syscall.SIGHUP:
					// Configuration is reloaded by the file watcher.
				default:
					if callbacks.Shutdown != nil {
						callbacks.Shutdown(received)
					}
					cancel()
				}
			}
		}
	}()
	return func() {
		stdsignal.Stop(sigCh)
		cancel()
		<-finished
	}
}

func killProcess(process *os.Process, graceful bool) error {
	if graceful {
		return process.Signal(syscall.SIGTERM)
	}
	return process.Signal(syscall.SIGKILL)
}
