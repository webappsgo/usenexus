//go:build !windows

package signal

import (
	"context"
	"os"
	"runtime"
	"syscall"
	"testing"
	"time"
)

const signalCallbackTimeout = 5 * time.Second

func TestUnixSignalMatrixRunsMaintenanceCallbacksAndGracefulShutdown(t *testing.T) {
	events := make(chan string, 4)
	ctx, stop := NotifyContext(context.Background(), Callbacks{
		ReopenLogs: func() { sendSignalEvent(t, events, "reopen") },
		DumpStatus: func() { sendSignalEvent(t, events, "status") },
		Shutdown:   func(received os.Signal) { sendSignalEvent(t, events, received.String()) },
	})
	defer stop()

	for _, signal := range []struct {
		value syscall.Signal
		want  string
	}{
		{value: syscall.SIGHUP, want: "hup"},
		{value: syscall.SIGUSR1, want: "reopen"},
		{value: syscall.SIGUSR2, want: "status"},
	} {
		if err := syscall.Kill(os.Getpid(), signal.value); err != nil {
			t.Fatalf("send signal %s: %v", signal.value, err)
		}
		if signal.want != "hup" {
			if got := waitSignalEvent(t, events); got != signal.want {
				t.Fatalf("signal %s event = %q, want %q", signal.value, got, signal.want)
			}
		}
		select {
		case <-ctx.Done():
			t.Fatalf("maintenance signal %s canceled the runtime", signal.value)
		default:
		}
	}

	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatalf("send SIGTERM: %v", err)
	}
	if got := waitSignalEvent(t, events); got != "terminated" {
		t.Fatalf("shutdown event = %q, want terminated", got)
	}
	select {
	case <-ctx.Done():
	case <-time.After(signalCallbackTimeout):
		t.Fatal("SIGTERM did not cancel the runtime")
	}
}

func TestUnixTerminationSignalMatrix(t *testing.T) {
	signals := []syscall.Signal{syscall.SIGTERM, syscall.SIGINT, syscall.SIGQUIT}
	if runtime.GOOS == "linux" {
		signals = append(signals, syscall.Signal(37))
	}
	for _, received := range signals {
		t.Run(received.String(), func(t *testing.T) {
			events := make(chan string, 1)
			ctx, stop := NotifyContext(context.Background(), Callbacks{
				Shutdown: func(signal os.Signal) { sendSignalEvent(t, events, signal.String()) },
			})
			defer stop()
			if err := syscall.Kill(os.Getpid(), received); err != nil {
				t.Fatalf("send %s: %v", received, err)
			}
			if got := waitSignalEvent(t, events); got != received.String() {
				t.Fatalf("shutdown event = %q, want %q", got, received.String())
			}
			select {
			case <-ctx.Done():
			case <-time.After(signalCallbackTimeout):
				t.Fatalf("%s did not cancel the runtime", received)
			}
		})
	}
}

func sendSignalEvent(t *testing.T, events chan<- string, event string) {
	t.Helper()
	select {
	case events <- event:
	case <-time.After(signalCallbackTimeout):
		t.Errorf("timed out recording signal event %q", event)
	}
}

func waitSignalEvent(t *testing.T, events <-chan string) string {
	t.Helper()
	select {
	case event := <-events:
		return event
	case <-time.After(signalCallbackTimeout):
		t.Fatal("timed out waiting for signal callback")
		return ""
	}
}
