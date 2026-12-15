package server

import (
	"context"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/config"
)

func TestRunSchedulerRegistersArticleExpiryGlobally(t *testing.T) {
	app, _ := maintenanceTestApp(t)
	app.SetArticleSpoolDir(t.TempDir())
	app.UpdateConfig(func(cfg *config.Config) {
		for name, settings := range cfg.Server.Scheduler.Tasks {
			settings.Enabled = false
			cfg.Server.Scheduler.Tasks[name] = settings
		}
		cfg.Server.Scheduler.Tasks["article_expiry"] = config.SchedulerTaskConfig{Schedule: "@daily", Enabled: true}
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		app.RunScheduler(ctx)
		close(done)
	}()
	deadline := time.Now().Add(3 * time.Second)
	var task scheduledTask
	for time.Now().Before(deadline) {
		app.schedulerMu.RLock()
		var exists bool
		task, exists = app.schedulerTasks["article_expiry"]
		app.schedulerMu.RUnlock()
		if exists {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if task.name == "" {
		cancel()
		<-done
		t.Fatal("article expiry task was not registered")
	}
	if task.typeID != "global" {
		cancel()
		<-done
		t.Fatalf("article expiry task type = %q, want global", task.typeID)
	}
	if err := task.run(context.Background()); err != nil {
		cancel()
		<-done
		t.Fatalf("scheduled article expiry callback: %v", err)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("scheduler did not stop after cancellation")
	}
}
