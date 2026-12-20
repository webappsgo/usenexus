//go:build windows

package terminal

import (
	"context"
	"os"
	"time"
)

func watchTerminalSize(ctx context.Context, output *os.File) {
	pollTerminalSize(ctx, 500*time.Millisecond, func() {
		_, _ = refreshTerminalSize(output)
	})
}
