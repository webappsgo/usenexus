package server

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v4/disk"
	"github.com/webappsgo/usenexus/src/server/store"
)

type databaseNotificationState struct {
	failures   int
	since      time.Time
	lastSent   time.Time
	lastLogged time.Time
}

func (s *databaseNotificationState) failed(now time.Time, threshold int, repeat time.Duration) bool {
	if s.failures == 0 {
		s.since = now
	}
	s.failures++
	if s.failures < threshold || !s.lastSent.IsZero() && now.Sub(s.lastSent) < repeat {
		return false
	}
	s.lastSent = now
	return true
}

func (s *databaseNotificationState) recovered() bool {
	wasFailing := s.failures > 0
	*s = databaseNotificationState{}
	return wasFailing
}

type diskNotificationState struct {
	lastSent time.Time
}

func (s *diskNotificationState) observe(usedPercent, threshold float64, now time.Time, repeat time.Duration) (notify, recovered bool) {
	if usedPercent <= threshold-5 {
		return false, !s.lastSent.IsZero()
	}
	if usedPercent < threshold {
		return false, false
	}
	if !s.lastSent.IsZero() && now.Sub(s.lastSent) < repeat {
		return false, false
	}
	s.lastSent = now
	return true, false
}

type diskVolumeUsage struct {
	key         string
	path        string
	usedPercent float64
	freeBytes   uint64
}

var databasePasswordPattern = regexp.MustCompile(`(?i)(password|passwd|pwd|token|secret|api[_-]?key)=([^&\s,;]+)`)
var databaseURLPasswordPattern = regexp.MustCompile(`(?i)(://[^/@:\s]+:)[^@/\s]+@`)

func sanitizeDatabaseProbeError(err error) string {
	if err == nil {
		return ""
	}
	message := databaseURLPasswordPattern.ReplaceAllString(err.Error(), `${1}[redacted]@`)
	message = databasePasswordPattern.ReplaceAllString(message, `${1}=[redacted]`)
	return truncateNotificationText(message, 1024)
}

func (a *App) checkDatabaseConnection(ctx context.Context) error {
	if a.Store == nil {
		return errors.New("database store is unavailable")
	}
	err := probeDatabaseHandles(ctx, a.Store)
	settings := a.configSnapshot().Server.Notifications.DatabaseError
	now := time.Now().UTC()
	if err == nil {
		a.notificationMonitorMu.Lock()
		recovered := a.databaseMonitor.recovered()
		a.notificationMonitorMu.Unlock()
		if recovered && a.Logger != nil {
			a.Logger.Info("Database connection recovered")
		}
		return nil
	}
	repeat, parseErr := time.ParseDuration(settings.Repeat)
	if parseErr != nil || repeat <= 0 {
		repeat = 24 * time.Hour
	}
	threshold := settings.Failures
	if threshold < 1 {
		threshold = 3
	}
	a.notificationMonitorMu.Lock()
	shouldNotify := a.databaseMonitor.failed(now, threshold, repeat)
	since := a.databaseMonitor.since
	shouldLog := false
	if a.Store.IsDegraded() && (a.databaseMonitor.lastLogged.IsZero() || now.Sub(a.databaseMonitor.lastLogged) >= 15*time.Minute) {
		a.databaseMonitor.lastLogged = now
		shouldLog = true
	}
	a.notificationMonitorMu.Unlock()
	if shouldLog && a.Logger != nil {
		a.Logger.Error(a.Store.DegradedMessage())
	}
	if !settings.Enabled || !shouldNotify {
		return nil
	}
	safeError := sanitizeDatabaseProbeError(err)
	if a.Logger != nil {
		a.Logger.Warn("Database connection problem", "since", since.Format(time.RFC3339), "error", safeError)
	}
	message := fmt.Sprintf("The server database probe has failed repeatedly since %s. Error: %s", since.Format(time.RFC3339), safeError)
	a.notifyAdminsWithTemplateDetails(ctx, "database_error", "error", "Database connection problem", message,
		"/server/"+a.configSnapshot().Server.AdminPath+"/notifications",
		map[string]string{"since": since.Format(time.RFC3339), "error": safeError, "timestamp": now.Format(time.RFC3339)})
	return nil
}

func probeDatabaseHandles(ctx context.Context, database *store.Store) error {
	if database.IsDegraded() {
		return errors.New("remote database is unavailable; the local mirror is serving requests")
	}
	if err := database.Ping(ctx, store.ServerOwner); err != nil {
		return fmt.Errorf("ping server database: %w", err)
	}
	if err := database.Ping(ctx, store.UsersOwner); err != nil {
		return fmt.Errorf("ping users database: %w", err)
	}
	writeCtx, cancelWrite := context.WithTimeout(ctx, 2*time.Second)
	err := database.WriteWithTimeout(writeCtx, store.ServerOwner, 2*time.Second, func(ctx context.Context, tx store.WriteTx) error {
		var result int
		return tx.QueryRowContext(ctx, "SELECT 1").Scan(&result)
	})
	cancelWrite()
	if err != nil {
		return fmt.Errorf("write database probe: %w", err)
	}
	readCtx, cancelRead := context.WithTimeout(ctx, 2*time.Second)
	defer cancelRead()
	return database.Read(readCtx, store.ServerOwner, func(ctx context.Context, db store.ReadOnlyDatabase) error {
		var result int
		return db.QueryRowContext(ctx, "SELECT 1").Scan(&result)
	})
}

func (a *App) checkDiskSpace(ctx context.Context) error {
	settings := a.configSnapshot().Server.Notifications.DiskLow
	if !settings.Enabled {
		a.notificationMonitorMu.Lock()
		a.diskMonitor = nil
		a.notificationMonitorMu.Unlock()
		return nil
	}
	paths := []string{a.DataDir, a.LogDir, a.BackupDir}
	volumes, err := readDiskVolumes(ctx, paths)
	if err != nil {
		return err
	}
	repeat, parseErr := time.ParseDuration(settings.Repeat)
	if parseErr != nil || repeat <= 0 {
		repeat = 24 * time.Hour
	}
	threshold := float64(settings.ThresholdPercent)
	if threshold < 1 || threshold > 100 {
		threshold = 85
	}
	now := time.Now().UTC()
	for _, volume := range volumes {
		a.notificationMonitorMu.Lock()
		if a.diskMonitor == nil {
			a.diskMonitor = make(map[string]diskNotificationState)
		}
		state := a.diskMonitor[volume.key]
		notify, recovered := state.observe(volume.usedPercent, threshold, now, repeat)
		if recovered {
			delete(a.diskMonitor, volume.key)
		} else if notify {
			a.diskMonitor[volume.key] = state
		}
		a.notificationMonitorMu.Unlock()
		if recovered {
			if a.Logger != nil {
				a.Logger.Info("Disk space recovered", "path", volume.path, "used_percent", volume.usedPercent)
			}
			continue
		}
		if !notify {
			continue
		}
		free := humanReadableBytes(volume.freeBytes)
		used := strconv.FormatFloat(volume.usedPercent, 'f', 1, 64)
		if a.Logger != nil {
			a.Logger.Warn("Disk space low", "path", volume.path, "used_percent", used, "free", free, "threshold_percent", settings.ThresholdPercent)
		}
		message := fmt.Sprintf("Disk space is low on %s. Used: %s%%. Free: %s. Threshold: %d%%.", volume.path, used, free, settings.ThresholdPercent)
		a.notifyAdminsWithTemplateDetails(ctx, "disk_low", "warning", "Disk space low", message,
			"/server/"+a.configSnapshot().Server.AdminPath+"/notifications",
			map[string]string{"path": volume.path, "used_percent": used, "free": free, "threshold_percent": strconv.Itoa(settings.ThresholdPercent), "timestamp": now.Format(time.RFC3339)})
	}
	return nil
}

func readDiskVolumes(ctx context.Context, paths []string) ([]diskVolumeUsage, error) {
	cleanPaths := make([]string, 0, len(paths))
	for _, path := range paths {
		path = strings.TrimSpace(path)
		if path == "" {
			continue
		}
		absolute, err := filepath.Abs(path)
		if err != nil {
			return nil, fmt.Errorf("resolve monitored disk path: %w", err)
		}
		cleanPaths = append(cleanPaths, filepath.Clean(absolute))
	}
	if len(cleanPaths) == 0 {
		return nil, nil
	}
	probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	partitions, err := disk.PartitionsWithContext(probeCtx, true)
	if err != nil {
		return nil, fmt.Errorf("list disk partitions: %w", err)
	}
	seen := make(map[string]bool, len(cleanPaths))
	volumes := make([]diskVolumeUsage, 0, len(cleanPaths))
	for _, path := range cleanPaths {
		partition := partitionForPath(path, partitions)
		key := strings.TrimSpace(partition.Device)
		if key == "" {
			key = filepath.Clean(partition.Mountpoint)
		}
		if key == "" {
			key = filepath.VolumeName(path)
		}
		if key == "" {
			key = path
		}
		if seen[key] {
			continue
		}
		usage, err := disk.UsageWithContext(probeCtx, path)
		if err != nil {
			return nil, fmt.Errorf("read disk usage for %s: %w", path, err)
		}
		seen[key] = true
		volumes = append(volumes, diskVolumeUsage{key: key, path: path, usedPercent: usage.UsedPercent, freeBytes: usage.Free})
	}
	return volumes, nil
}

func partitionForPath(path string, partitions []disk.PartitionStat) disk.PartitionStat {
	best := disk.PartitionStat{Mountpoint: filepath.VolumeName(path) + string(filepath.Separator)}
	bestLength := -1
	for _, partition := range partitions {
		mountpoint := filepath.Clean(partition.Mountpoint)
		relative, err := filepath.Rel(mountpoint, path)
		if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			continue
		}
		if len(mountpoint) > bestLength {
			best, bestLength = partition, len(mountpoint)
		}
	}
	return best
}

func humanReadableBytes(value uint64) string {
	const unit = 1024
	if value < unit {
		return fmt.Sprintf("%d B", value)
	}
	amount := float64(value)
	units := []string{"KB", "MB", "GB", "TB", "PB"}
	for _, name := range units {
		amount /= unit
		if amount < unit || name == "PB" {
			return fmt.Sprintf("%.1f %s", amount, name)
		}
	}
	return fmt.Sprintf("%d B", value)
}
