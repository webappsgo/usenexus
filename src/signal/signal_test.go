package signal

import (
	"context"
	"testing"
	"time"
)

func TestNotifyContextStopsWhenParentIsCanceled(t *testing.T) {
	parent, cancelParent := context.WithCancel(context.Background())
	ctx, stop := NotifyContext(parent, Callbacks{})
	cancelParent()
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("signal context did not inherit parent cancellation")
	}
	stop()
}
