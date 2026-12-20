package terminal

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestPollTerminalSizeRefreshesUntilCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var refreshes atomic.Int32
	refreshed := make(chan struct{})
	done := make(chan struct{})
	go func() {
		pollTerminalSize(ctx, 5*time.Millisecond, func() {
			if refreshes.Add(1) == 2 {
				close(refreshed)
			}
		})
		close(done)
	}()

	select {
	case <-refreshed:
	case <-time.After(time.Second):
		cancel()
		<-done
		t.Fatal("polling did not refresh terminal dimensions")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("polling did not stop after cancellation")
	}
	completed := refreshes.Load()
	time.Sleep(20 * time.Millisecond)
	if refreshes.Load() != completed {
		t.Fatal("polling continued after cancellation")
	}
}
