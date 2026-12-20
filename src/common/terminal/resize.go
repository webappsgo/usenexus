package terminal

import (
	"context"
	"os"
	"time"
)

// StartResizeWatcher initializes terminal dimensions and keeps them current until ctx ends.
func StartResizeWatcher(ctx context.Context) TerminalSize {
	size, err := refreshTerminalSize(os.Stdout)
	if err != nil {
		size = GetTerminalSize()
	}
	go watchTerminalSize(ctx, os.Stdout)
	return size
}

func pollTerminalSize(ctx context.Context, interval time.Duration, refresh func()) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			refresh()
		}
	}
}
