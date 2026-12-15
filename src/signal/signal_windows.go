//go:build windows

package signal

import (
	"context"
	"os"
	stdsignal "os/signal"
)

func notify(ctx context.Context, cancel context.CancelFunc, callbacks Callbacks) func() {
	sigCh := make(chan os.Signal, 1)
	stdsignal.Notify(sigCh, os.Interrupt)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		select {
		case <-ctx.Done():
		case received := <-sigCh:
			if callbacks.Shutdown != nil {
				callbacks.Shutdown(received)
			}
			cancel()
		}
	}()
	return func() {
		stdsignal.Stop(sigCh)
		cancel()
		<-finished
	}
}

func killProcess(process *os.Process, _ bool) error {
	return process.Kill()
}
