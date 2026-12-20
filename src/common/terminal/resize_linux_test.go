//go:build linux

package terminal

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestResizeWatcherRefreshesDimensionsAfterSIGWINCH(t *testing.T) {
	masterFD, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open pseudo-terminal master: %v", err)
	}
	master := os.NewFile(uintptr(masterFD), "terminal-pty-master")
	t.Cleanup(func() { _ = master.Close() })
	if err := unix.IoctlSetPointerInt(masterFD, unix.TIOCSPTLCK, 0); err != nil {
		t.Fatalf("unlock pseudo-terminal: %v", err)
	}
	terminalNumber, err := unix.IoctlGetInt(masterFD, unix.TIOCGPTN)
	if err != nil {
		t.Fatalf("read pseudo-terminal number: %v", err)
	}
	slave, err := os.OpenFile(filepath.Join("/dev/pts", strconv.Itoa(terminalNumber)), os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("open pseudo-terminal slave: %v", err)
	}
	t.Cleanup(func() { _ = slave.Close() })
	if err := unix.IoctlSetWinsize(int(slave.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Col: 80, Row: 24}); err != nil {
		t.Fatalf("set initial pseudo-terminal size: %v", err)
	}
	previousStdout := os.Stdout
	os.Stdout = slave
	t.Cleanup(func() { os.Stdout = previousStdout })
	if _, err := refreshTerminalSize(slave); err != nil {
		t.Fatalf("read initial terminal size: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		watchTerminalSize(ctx, slave)
		close(done)
	}()
	if err := unix.IoctlSetWinsize(int(slave.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Col: 101, Row: 31}); err != nil {
		cancel()
		t.Fatalf("resize pseudo-terminal: %v", err)
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if err := syscall.Kill(os.Getpid(), syscall.SIGWINCH); err != nil {
			cancel()
			t.Fatalf("send SIGWINCH: %v", err)
		}
		if size := currentSize.Load(); size != nil && size.Cols == 101 && size.Rows == 31 {
			cancel()
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("resize watcher did not stop when its context was canceled")
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	t.Fatalf("resize watcher did not record the new size: %+v", currentSize.Load())
}
