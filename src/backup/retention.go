package backup

import (
	"archive/tar"
	"compress/gzip"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v4/disk"
	"github.com/webappsgo/usenexus/src/config"
)

var datedBackupPattern = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2})(?:_(\d{6}))?$`)

// Retention sets the full-backup counts and volume size cap.
type Retention struct {
	MaxBackups   int
	KeepWeekly   int
	KeepMonthly  int
	KeepYearly   int
	MaxTotalSize string
}

// ErrProtectedBaseExceedsCap means a retained incremental's base prevents meeting the size cap.
var ErrProtectedBaseExceedsCap = errors.New("backup size cap exceeded by protected incremental base")

type backupFile struct {
	name     string
	path     string
	date     time.Time
	size     int64
	modTime  time.Time
	category string
}

// ApplyRetention prunes only files matching the application's backup filename patterns.
// Call it only after the new archive has passed Read verification.
func ApplyRetention(directory, project string, retention Retention) ([]string, error) {
	if project == "" || filepath.Base(project) != project || strings.ContainsAny(project, `/\\`) {
		return nil, errors.New("invalid project name")
	}
	if retention.MaxBackups < 1 {
		retention.MaxBackups = 1
	}
	if retention.KeepWeekly < 0 {
		retention.KeepWeekly = 0
	}
	if retention.KeepMonthly < 0 {
		retention.KeepMonthly = 0
	}
	if retention.KeepYearly < 0 {
		retention.KeepYearly = 0
	}
	capBytes, err := totalSizeLimit(retention.MaxTotalSize, directory)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return nil, fmt.Errorf("read backup directory: %w", err)
	}
	files := make([]backupFile, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return nil, fmt.Errorf("inspect backup %s: %w", entry.Name(), err)
		}
		if !info.Mode().IsRegular() {
			continue
		}
		if !matchesBackupName(entry.Name(), project) {
			continue
		}
		item := backupFile{name: entry.Name(), path: filepath.Join(directory, entry.Name()), size: info.Size(), modTime: info.ModTime().UTC()}
		item.date = backupDate(entry.Name(), project, item.modTime)
		item.category = "daily"
		if item.date.Month() == time.January && item.date.Day() == 1 {
			item.category = "yearly"
		} else if item.date.Day() == 1 {
			item.category = "monthly"
		} else if item.date.Weekday() == time.Sunday {
			item.category = "weekly"
		}
		files = append(files, item)
	}
	sort.Slice(files, func(i, j int) bool {
		if files[i].date.Equal(files[j].date) {
			return files[i].modTime.Before(files[j].modTime)
		}
		return files[i].date.Before(files[j].date)
	})
	protected := map[string]bool{}
	for _, item := range files {
		if isIncrementalName(item.name, project) {
			base, err := baseNameFromFile(item.path)
			if err != nil {
				return nil, fmt.Errorf("inspect incremental base for %s: %w", item.name, err)
			}
			if base != "" {
				protected[base] = true
			}
		}
	}
	keep := map[string]bool{}
	keepNewestCategory(files, "yearly", retention.KeepYearly, keep)
	keepNewestCategory(files, "monthly", retention.KeepMonthly, keep)
	keepNewestCategory(files, "weekly", retention.KeepWeekly, keep)
	keepNewestCategory(files, "daily", retention.MaxBackups, keep)
	for name := range protected {
		keep[name] = true
	}
	for _, item := range files {
		if isIncrementalName(item.name, project) {
			keep[item.name] = true
		}
	}
	deleted := make([]string, 0)
	for _, item := range files {
		if keep[item.name] {
			continue
		}
		if err := os.Remove(item.path); err != nil {
			return deleted, fmt.Errorf("remove expired backup %s: %w", item.name, err)
		}
		deleted = append(deleted, item.name)
	}
	if capBytes > 0 {
		remaining, err := listRegularBackups(directory, project)
		if err != nil {
			return deleted, err
		}
		var total int64
		for _, item := range remaining {
			total += item.size
		}
		for _, item := range remaining {
			if total <= capBytes {
				break
			}
			if protected[item.name] {
				continue
			}
			if err := os.Remove(item.path); err != nil {
				return deleted, fmt.Errorf("remove backup above size cap %s: %w", item.name, err)
			}
			deleted = append(deleted, item.name)
			total -= item.size
		}
		if total > capBytes {
			return deleted, ErrProtectedBaseExceedsCap
		}
	}
	return deleted, nil
}

func keepNewestCategory(files []backupFile, category string, count int, keep map[string]bool) {
	if count <= 0 {
		return
	}
	for index := len(files) - 1; index >= 0 && count > 0; index-- {
		if files[index].category == category && !isIncrementalName(files[index].name, "") {
			keep[files[index].name] = true
			count--
		}
	}
}

func matchesBackupName(name, project string) bool {
	if isIncrementalName(name, project) {
		return true
	}
	if strings.HasPrefix(name, project+"-") && strings.Contains(strings.TrimPrefix(name, project+"-"), ".tar.gz") {
		return true
	}
	prefix := project + "_backup_"
	if !strings.HasPrefix(name, prefix) {
		return false
	}
	base := strings.TrimSuffix(strings.TrimSuffix(name, ".enc"), ".tar.gz")
	return strings.HasPrefix(base, prefix)
}

func isIncrementalName(name, project string) bool {
	if project == "" {
		return strings.Contains(name, "-daily.tar.gz") || strings.Contains(name, "-hourly.tar.gz")
	}
	return name == project+"-daily.tar.gz" || name == project+"-daily.tar.gz.enc" || name == project+"-hourly.tar.gz" || name == project+"-hourly.tar.gz.enc"
}

func backupDate(name, project string, fallback time.Time) time.Time {
	prefix := project + "_backup_"
	if strings.HasPrefix(name, prefix) {
		base := strings.TrimSuffix(strings.TrimSuffix(name, ".enc"), ".tar.gz")
		stamp := strings.TrimPrefix(base, prefix)
		if match := datedBackupPattern.FindStringSubmatch(stamp); match != nil {
			if date, err := time.ParseInLocation("2006-01-02", match[1], time.UTC); err == nil {
				return date
			}
		}
	}
	return fallback
}

func listRegularBackups(directory, project string) ([]backupFile, error) {
	entries, err := os.ReadDir(directory)
	if err != nil {
		return nil, err
	}
	files := make([]backupFile, 0)
	for _, entry := range entries {
		if !matchesBackupName(entry.Name(), project) {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() {
			continue
		}
		files = append(files, backupFile{name: entry.Name(), path: filepath.Join(directory, entry.Name()), size: info.Size(), date: backupDate(entry.Name(), project, info.ModTime()), modTime: info.ModTime()})
	}
	sort.Slice(files, func(i, j int) bool {
		if files[i].date.Equal(files[j].date) {
			return files[i].modTime.Before(files[j].modTime)
		}
		return files[i].date.Before(files[j].date)
	})
	return files, nil
}

func totalSizeLimit(value, directory string) (int64, error) {
	value = strings.TrimSpace(strings.ToLower(value))
	if value == "" || value == "none" || config.IsFalsy(value) {
		return 0, nil
	}
	if strings.HasSuffix(value, "%") {
		percent, err := strconv.ParseFloat(strings.TrimSuffix(value, "%"), 64)
		if err != nil || percent <= 0 || percent > 100 {
			return 0, fmt.Errorf("invalid backup max_total_size %q", value)
		}
		usage, err := disk.Usage(directory)
		if err != nil {
			return 0, fmt.Errorf("measure backup volume: %w", err)
		}
		return int64(float64(usage.Total) * percent / 100), nil
	}
	multiplier := int64(1)
	for _, suffix := range []struct {
		name   string
		factor int64
	}{{"gib", 1 << 30}, {"gb", 1 << 30}, {"g", 1 << 30}, {"mib", 1 << 20}, {"mb", 1 << 20}, {"m", 1 << 20}, {"kib", 1 << 10}, {"kb", 1 << 10}, {"k", 1 << 10}, {"b", 1}} {
		if strings.HasSuffix(value, suffix.name) {
			multiplier = suffix.factor
			value = strings.TrimSpace(strings.TrimSuffix(value, suffix.name))
			break
		}
	}
	amount, err := strconv.ParseInt(value, 10, 64)
	if err != nil || amount < 0 || (amount > 0 && amount > int64(^uint64(0)>>1)/multiplier) {
		return 0, fmt.Errorf("invalid backup max_total_size")
	}
	return amount * multiplier, nil
}

func baseNameFromFile(file string) (result string, resultErr error) {
	f, err := os.Open(file)
	if err != nil {
		return "", err
	}
	defer func() {
		if err := f.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close backup file: %w", err))
		}
	}()
	prefix := make([]byte, 5)
	if _, err := io.ReadFull(f, prefix); err != nil {
		return "", err
	}
	if string(prefix) == magic {
		header := make([]byte, 50)
		if _, err := io.ReadFull(f, header); err != nil {
			return "", err
		}
		length := int(binary.BigEndian.Uint16(header[48:50]))
		if length > maxBaseName {
			return "", ErrCorruptArchive
		}
		name := make([]byte, length)
		if _, err := io.ReadFull(f, name); err != nil {
			return "", err
		}
		if length > 0 && !validBaseName(string(name)) {
			return "", ErrCorruptArchive
		}
		return string(name), nil
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	gz, err := gzip.NewReader(f)
	if err != nil {
		return "", err
	}
	defer func() {
		if err := gz.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close backup gzip stream: %w", err))
		}
	}()
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return "", nil
		}
		if err != nil {
			return "", err
		}
		if h.Name != "manifest.json" {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(tr, 1<<20))
		if err != nil {
			return "", err
		}
		var manifest Manifest
		if err := json.Unmarshal(data, &manifest); err != nil {
			return "", err
		}
		if manifest.Type != "incremental" {
			return "", nil
		}
		return manifest.BaseBackup, nil
	}
}
