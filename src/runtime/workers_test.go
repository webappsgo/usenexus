package runtime

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestWaitForRuntimeWorkersRequiresEveryWorkerToStop(t *testing.T) {
	stopped := make(chan struct{})
	close(stopped)
	active := make(chan struct{})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()

	if err := waitForRuntimeWorkers(ctx, stopped, active); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("wait for active worker error = %v, want deadline exceeded", err)
	}

	close(active)
	if err := waitForRuntimeWorkers(context.Background(), stopped, active); err != nil {
		t.Fatalf("wait for stopped workers: %v", err)
	}
}

func TestRunRestoreAfterDrainDoesNotRestoreWhenWriterDrainFails(t *testing.T) {
	failure := errors.New("writer drain failed")
	for _, failAt := range []string{"stop", "wait"} {
		t.Run(failAt, func(t *testing.T) {
			restoreCalled := false
			waitCalled := false
			stopWriters := func(context.Context) error {
				if failAt == "stop" {
					return failure
				}
				return nil
			}
			waitWriters := func(context.Context) error {
				waitCalled = true
				if failAt == "wait" {
					return failure
				}
				return nil
			}
			err := runRestoreAfterDrain(context.Background(), func(context.Context) error {
				restoreCalled = true
				return nil
			}, stopWriters, waitWriters, nil)
			assertRestoreExitCode(t, err)
			if !errors.Is(err, failure) {
				t.Fatalf("restore lifecycle error = %v, want writer drain failure", err)
			}
			if restoreCalled {
				t.Fatal("restore ran after a writer drain failure")
			}
			if waitCalled != (failAt == "wait") {
				t.Fatalf("wait writers called = %v, want %v", waitCalled, failAt == "wait")
			}
		})
	}
}

func TestRunRestoreAfterDrainRestartsAfterSuccessfulRestore(t *testing.T) {
	tests := []struct {
		name        string
		restoreErr  error
		restartErr  error
		wantMessage string
	}{
		{name: "success"},
		{name: "failure", restoreErr: errors.New("restore rejected"), wantMessage: "restore failed; restart to recover"},
		{name: "restart failure", restartErr: errors.New("exec failed"), wantMessage: "verified backup restored, but process restart failed"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			restoreCalled := false
			restartCalled := false
			var steps []string
			err := runRestoreAfterDrain(context.Background(), func(ctx context.Context) error {
				steps = append(steps, "restore")
				restoreCalled = true
				if _, ok := ctx.Deadline(); !ok {
					t.Fatal("restore job did not receive a bounded context")
				}
				return test.restoreErr
			}, func(context.Context) error {
				steps = append(steps, "stop writers")
				return nil
			}, func(context.Context) error {
				steps = append(steps, "wait writers")
				return nil
			}, func() error {
				restartCalled = true
				steps = append(steps, "restart")
				return test.restartErr
			})
			if test.restoreErr == nil && test.restartErr == nil {
				if err != nil {
					t.Fatalf("successful in-place restore restart returned an error: %v", err)
				}
			} else {
				assertRestoreExitCode(t, err)
			}
			if !restoreCalled {
				t.Fatal("restore job was not called after successful writer drain")
			}
			wantSteps := "stop writers,wait writers,restore,restart"
			if test.restoreErr != nil {
				wantSteps = "stop writers,wait writers,restore"
			}
			if got := strings.Join(steps, ","); got != wantSteps {
				t.Fatalf("restore lifecycle order = %q", got)
			}
			if restartCalled != (test.restoreErr == nil) {
				t.Fatalf("process restart called = %v, want %t", restartCalled, test.restoreErr == nil)
			}
			if test.wantMessage != "" && !strings.Contains(err.Error(), test.wantMessage) {
				t.Fatalf("restore lifecycle error = %v, want message containing %q", err, test.wantMessage)
			}
			if test.restoreErr != nil && !errors.Is(err, test.restoreErr) {
				t.Fatalf("restore lifecycle error = %v, want wrapped restore error", err)
			}
			if test.restartErr != nil && !errors.Is(err, test.restartErr) {
				t.Fatalf("restore lifecycle error = %v, want wrapped restart error", err)
			}
		})
	}
}

func assertRestoreExitCode(t *testing.T, err error) {
	t.Helper()
	var coded interface{ ExitCode() int }
	if !errors.As(err, &coded) || coded.ExitCode() != 75 {
		t.Fatalf("restore lifecycle exit = %v, want supervisor exit code 75", err)
	}
}
