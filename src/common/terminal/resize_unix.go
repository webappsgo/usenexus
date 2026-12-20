//go:build aix || darwin || dragonfly || freebsd || illumos || linux || netbsd || openbsd || solaris

package terminal

import (
	"context"
	"os"
	"os/signal"
	"syscall"
)

func watchTerminalSize(ctx context.Context, output *os.File) {
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGWINCH)
	defer signal.Stop(signals)

	for {
		select {
		case <-ctx.Done():
			return
		case <-signals:
			_, _ = refreshTerminalSize(output)
		}
	}
}
