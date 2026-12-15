package server

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shirou/gopsutil/v4/disk"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestDatabaseNotificationStateThresholdRepeatAndRecovery(t *testing.T) {
	base := time.Date(2026, time.December, 7, 12, 0, 0, 0, time.UTC)
	state := databaseNotificationState{}
	if state.failed(base, 3, 24*time.Hour) || state.failed(base.Add(time.Minute), 3, 24*time.Hour) {
		t.Fatal("database alert fired before the configured failure threshold")
	}
	if !state.failed(base.Add(2*time.Minute), 3, 24*time.Hour) || !state.since.Equal(base) {
		t.Fatalf("database alert did not fire at threshold with first-failure time: %+v", state)
	}
	if state.failed(base.Add(23*time.Hour), 3, 24*time.Hour) {
		t.Fatal("database alert repeated before its configured interval")
	}
	if !state.failed(base.Add(24*time.Hour+2*time.Minute), 3, 24*time.Hour) {
		t.Fatal("database alert did not repeat at its configured interval")
	}
	if !state.recovered() || state.recovered() {
		t.Fatal("database recovery did not reset active failure state exactly once")
	}
	if state.failed(base.Add(25*time.Hour), 3, 24*time.Hour) {
		t.Fatal("database alert fired before a new failure run reached its threshold")
	}
}

func TestDiskNotificationStateRepeatHysteresisAndRecovery(t *testing.T) {
	base := time.Date(2026, time.December, 7, 12, 0, 0, 0, time.UTC)
	state := diskNotificationState{}
	if notify, recovered := state.observe(85, 85, base, 24*time.Hour); !notify || recovered {
		t.Fatalf("first threshold crossing = (%t, %t), want notification", notify, recovered)
	}
	if notify, recovered := state.observe(90, 85, base.Add(time.Hour), 24*time.Hour); notify || recovered {
		t.Fatalf("disk alert repeated before configured interval = (%t, %t)", notify, recovered)
	}
	if notify, recovered := state.observe(82, 85, base.Add(2*time.Hour), 24*time.Hour); notify || recovered {
		t.Fatalf("disk state recovered before the 5-point hysteresis = (%t, %t)", notify, recovered)
	}
	if notify, recovered := state.observe(80, 85, base.Add(3*time.Hour), 24*time.Hour); notify || !recovered {
		t.Fatalf("disk recovery at hysteresis boundary = (%t, %t)", notify, recovered)
	}
	state = diskNotificationState{}
	if notify, recovered := state.observe(90, 85, base.Add(4*time.Hour), 24*time.Hour); !notify || recovered {
		t.Fatalf("disk alert did not reset after recovery = (%t, %t)", notify, recovered)
	}
	if notify, recovered := state.observe(90, 85, base.Add(28*time.Hour), 24*time.Hour); !notify || recovered {
		t.Fatalf("disk alert did not repeat after configured interval = (%t, %t)", notify, recovered)
	}
}

func TestDatabaseProbeUsesReadAndWriteHandlesAndRedactsCredentials(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	if err := probeDatabaseHandles(ctx, database); err != nil {
		t.Fatalf("healthy read/write database probe: %v", err)
	}
	safe := sanitizeDatabaseProbeError(errors.New("connect postgres://admin:private@db.example.test/app password=also-private"))
	if strings.Contains(safe, "private") || !strings.Contains(safe, "[redacted]") {
		t.Fatalf("database error was not safely redacted: %q", safe)
	}
}

func TestPartitionForPathUsesMostSpecificContainingMount(t *testing.T) {
	root := t.TempDir()
	archive := filepath.Join(root, "archive")
	path := filepath.Join(archive, "backups")
	partitions := []disk.PartitionStat{
		{Device: "root-device", Mountpoint: root},
		{Device: "archive-device", Mountpoint: archive},
	}
	if got := partitionForPath(path, partitions); got.Device != "archive-device" {
		t.Fatalf("selected partition = %+v, want most specific containing mount", got)
	}
}
