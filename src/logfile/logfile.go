package logfile

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/logdelivery"
)

type Files struct {
	mu        sync.Mutex
	directory string
	settings  config.ServerLogsConfig
	files     map[string]*os.File
	policies  map[string]config.LogFileConfig
	openedAt  map[string]time.Time
	secrets   []string
}

type handler struct {
	next   slog.Handler
	files  *Files
	attrs  []slog.Attr
	groups []string
}

type record struct {
	Time   time.Time      `json:"time"`
	Level  string         `json:"level"`
	Msg    string         `json:"msg"`
	Fields map[string]any `json:"fields,omitempty"`
}

func New(directory string, settings config.ServerLogsConfig) (*Files, error) {
	return NewWithSecrets(directory, settings, nil)
}

func NewWithSecrets(directory string, settings config.ServerLogsConfig, secrets []string) (*Files, error) {
	if directory == "" {
		return nil, errors.New("log directory is required")
	}
	absolute, err := filepath.Abs(directory)
	if err != nil {
		return nil, fmt.Errorf("resolve log directory: %w", err)
	}
	if err := os.MkdirAll(absolute, 0750); err != nil {
		return nil, fmt.Errorf("create log directory: %w", err)
	}
	if info, err := os.Lstat(absolute); err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("log directory must be a real directory")
	}
	files := &Files{directory: absolute, settings: settings, files: make(map[string]*os.File), policies: make(map[string]config.LogFileConfig), openedAt: make(map[string]time.Time), secrets: append([]string(nil), secrets...)}
	for _, item := range []struct {
		name     string
		settings config.LogFileConfig
		enabled  bool
	}{{"access.log", settings.Access, enabled(settings.Access.Enabled, true)}, {"server.log", settings.Server, enabled(settings.Server.Enabled, true)}, {"error.log", settings.Error, enabled(settings.Error.Enabled, true)}, {"security.log", settings.Security, enabled(settings.Security.Enabled, true)}, {"debug.log", settings.Debug, enabled(settings.Debug.Enabled, false)}} {
		if !item.enabled {
			continue
		}
		if item.name == "access.log" && settings.Access.Filename != "" {
			item.name = settings.Access.Filename
		}
		if item.name == "error.log" && settings.Error.Filename != "" {
			item.name = settings.Error.Filename
		}
		if item.settings.Rotate == "" {
			item.settings.Rotate = settings.Defaults.Rotate
		}
		if item.settings.Keep == "" {
			item.settings.Keep = settings.Defaults.Keep
		}
		if item.settings.Custom == "" {
			item.settings.Custom = settings.Defaults.Custom
		}
		item.settings.Compress = settings.Defaults.Compress
		file, err := openLogFile(absolute, item.name)
		if err != nil {
			_ = files.Close()
			return nil, err
		}
		kind := strings.TrimSuffix(item.name, ".log")
		files.files[kind] = file
		files.policies[kind] = item.settings
		info, err := file.Stat()
		if err != nil {
			_ = files.Close()
			return nil, fmt.Errorf("inspect %s log file: %w", kind, err)
		}
		files.openedAt[kind] = info.ModTime()
		if err := pruneRotated(absolute, item.name, item.settings.Keep, time.Now()); err != nil {
			_ = files.Close()
			return nil, fmt.Errorf("apply %s log retention: %w", kind, err)
		}
	}
	return files, nil
}

func enabled(setting *bool, fallback bool) bool {
	if setting == nil {
		return fallback
	}
	return *setting
}

func openLogFile(directory, name string) (*os.File, error) {
	path := filepath.Join(directory, name)
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("log path %s is not a regular file", name)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("inspect log path %s: %w", name, err)
	}
	file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return nil, fmt.Errorf("open log file %s: %w", name, err)
	}
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("protect log file %s: %w", name, err)
	}
	return file, nil
}

func (files *Files) Handler(next slog.Handler) slog.Handler {
	return &handler{next: next, files: files}
}

// Reopen replaces every active file handle with a handle to its current path.
// This lets external rotation move the old files without stopping logging.
func (files *Files) Reopen() error {
	if files == nil {
		return nil
	}
	files.mu.Lock()
	defer files.mu.Unlock()
	var failures []error
	for name, current := range files.files {
		opened, err := openLogFile(files.directory, name+".log")
		if err != nil {
			failures = append(failures, fmt.Errorf("reopen %s log: %w", name, err))
			continue
		}
		files.files[name] = opened
		if info, statErr := opened.Stat(); statErr == nil {
			files.openedAt[name] = info.ModTime()
		}
		if err := current.Close(); err != nil {
			failures = append(failures, fmt.Errorf("close rotated %s log: %w", name, err))
		}
	}
	return errors.Join(failures...)
}

func (files *Files) WriteEvent(category, level, message string, at time.Time, fields map[string]any) error {
	if files == nil {
		return nil
	}
	if at.IsZero() {
		at = time.Now()
	}
	values := make(map[string]any, len(fields)+1)
	values["category"] = category
	for key, value := range fields {
		values[key] = logdelivery.RedactValue(value, key, files.secrets)
	}
	return files.write(category, record{Time: at, Level: strings.ToUpper(level), Msg: ascii(logdelivery.RedactText(message, files.secrets)), Fields: values})
}

func (files *Files) Close() error {
	if files == nil {
		return nil
	}
	files.mu.Lock()
	defer files.mu.Unlock()
	var failures []error
	for name, file := range files.files {
		if err := file.Sync(); err != nil {
			failures = append(failures, fmt.Errorf("sync %s log: %w", name, err))
		}
		if err := file.Close(); err != nil {
			failures = append(failures, fmt.Errorf("close %s log: %w", name, err))
		}
		delete(files.files, name)
	}
	return errors.Join(failures...)
}

func (wrapped *handler) Enabled(ctx context.Context, level slog.Level) bool {
	return wrapped.next.Enabled(ctx, level)
}

func (wrapped *handler) Handle(ctx context.Context, item slog.Record) error {
	sanitized := slog.NewRecord(item.Time, item.Level, logdelivery.RedactText(item.Message, wrapped.files.secrets), item.PC)
	for _, attr := range wrapped.attrs {
		sanitized.AddAttrs(redactAttr(attr, wrapped.files.secrets))
	}
	item.Attrs(func(attr slog.Attr) bool {
		sanitized.AddAttrs(redactAttr(attr, wrapped.files.secrets))
		return true
	})
	if err := wrapped.next.Handle(ctx, sanitized); err != nil {
		return err
	}
	fields := make(map[string]any, item.NumAttrs()+len(wrapped.attrs))
	for _, attr := range wrapped.attrs {
		addField(fields, wrapped.groups, redactAttr(attr, wrapped.files.secrets), wrapped.files.secrets)
	}
	sanitized.Attrs(func(attr slog.Attr) bool {
		addField(fields, wrapped.groups, attr, wrapped.files.secrets)
		return true
	})
	category, _ := fields["category"].(string)
	if category == "" {
		category = "server"
	}
	entry := record{Time: item.Time, Level: strings.ToUpper(item.Level.String()), Msg: ascii(sanitized.Message), Fields: fields}
	return wrapped.files.write(category, entry)
}

func (wrapped *handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	copy := &handler{next: wrapped.next.WithAttrs(attrs), files: wrapped.files, attrs: append([]slog.Attr(nil), wrapped.attrs...), groups: append([]string(nil), wrapped.groups...)}
	copy.attrs = append(copy.attrs, attrs...)
	return copy
}

func (wrapped *handler) WithGroup(name string) slog.Handler {
	copy := &handler{next: wrapped.next.WithGroup(name), files: wrapped.files, attrs: append([]slog.Attr(nil), wrapped.attrs...), groups: append([]string(nil), wrapped.groups...)}
	if name != "" {
		copy.groups = append(copy.groups, name)
	}
	return copy
}

func addField(fields map[string]any, groups []string, attr slog.Attr, secrets []string) {
	attr.Value = attr.Value.Resolve()
	if attr.Equal(slog.Attr{}) {
		return
	}
	if attr.Value.Kind() == slog.KindGroup {
		prefix := append(append([]string(nil), groups...), attr.Key)
		for _, child := range attr.Value.Group() {
			addField(fields, prefix, child, secrets)
		}
		return
	}
	key := strings.Join(append(append([]string(nil), groups...), attr.Key), ".")
	fields[key] = asciiValue(logdelivery.RedactValue(attr.Value.Any(), attr.Key, secrets))
}

func redactAttr(attr slog.Attr, secrets []string) slog.Attr {
	attr.Value = attr.Value.Resolve()
	if attr.Value.Kind() == slog.KindGroup {
		children := attr.Value.Group()
		for index := range children {
			children[index] = redactAttr(children[index], secrets)
		}
		attr.Value = slog.GroupValue(children...)
		return attr
	}
	attr.Value = slog.AnyValue(logdelivery.RedactValue(attr.Value.Any(), attr.Key, secrets))
	return attr
}

func (files *Files) write(category string, entry record) error {
	targets := make([]string, 0, 2)
	switch category {
	case "access":
		targets = append(targets, "access")
		if status, ok := integerValue(entry.Fields["status"]); ok && status >= 400 {
			targets = append(targets, "error")
		}
	case "error":
		targets = append(targets, "server", "error")
	case "security":
		targets = append(targets, "security")
	case "debug":
		targets = append(targets, "debug")
	default:
		targets = append(targets, "server")
		if entry.Level == "ERROR" {
			targets = append(targets, "error")
		}
	}
	files.mu.Lock()
	defer files.mu.Unlock()
	var failures []error
	for _, target := range targets {
		file := files.files[target]
		if file == nil {
			continue
		}
		line, err := files.format(target, entry)
		if err == nil {
			line = []byte(ascii(string(line)))
			line = append(line, '\n')
			if rotationDue(files.policies[target].Rotate, file, int64(len(line)), files.openedAt[target], time.Now()) {
				file, err = files.rotate(target, file, time.Now())
				if file != nil {
					files.files[target] = file
				}
			}
			if err == nil {
				_, err = file.Write(line)
			}
		}
		if err != nil {
			failures = append(failures, fmt.Errorf("write %s log: %w", target, err))
		}
	}
	return errors.Join(failures...)
}

func integerValue(value any) (int64, bool) {
	switch typed := value.(type) {
	case int:
		return int64(typed), true
	case int8:
		return int64(typed), true
	case int16:
		return int64(typed), true
	case int32:
		return int64(typed), true
	case int64:
		return typed, true
	case uint:
		return int64(typed), true
	case uint8:
		return int64(typed), true
	case uint16:
		return int64(typed), true
	case uint32:
		return int64(typed), true
	case uint64:
		if typed <= uint64(^uint64(0)>>1) {
			return int64(typed), true
		}
	}
	return 0, false
}

func rotationDue(policy string, file *os.File, addedBytes int64, openedAt, now time.Time) bool {
	info, err := file.Stat()
	if err != nil {
		return false
	}
	for _, component := range strings.Split(strings.ToLower(policy), ",") {
		component = strings.TrimSpace(component)
		switch component {
		case "daily":
			old, current := openedAt, now
			if old.Year() != current.Year() || old.YearDay() != current.YearDay() {
				return true
			}
		case "weekly":
			oldYear, oldWeek := openedAt.ISOWeek()
			currentYear, currentWeek := now.ISOWeek()
			if oldYear != currentYear || oldWeek != currentWeek {
				return true
			}
		case "monthly":
			old, current := openedAt, now
			if old.Year() != current.Year() || old.Month() != current.Month() {
				return true
			}
		case "yearly":
			if openedAt.Year() != now.Year() {
				return true
			}
		default:
			if limit, parseErr := config.ParseByteSize(component); parseErr == nil && limit > 0 && info.Size()+addedBytes > limit {
				return true
			}
		}
	}
	return false
}

func (files *Files) rotate(kind string, current *os.File, now time.Time) (*os.File, error) {
	name := kind + ".log"
	path := filepath.Join(files.directory, name)
	if err := current.Sync(); err != nil {
		return current, fmt.Errorf("sync current log: %w", err)
	}
	if err := current.Close(); err != nil {
		reopened, openErr := openLogFile(files.directory, name)
		return reopened, errors.Join(fmt.Errorf("close current log: %w", err), openErr)
	}
	rotated := path + "." + now.UTC().Format("20060102T150405.000000000Z")
	for suffix := 1; ; suffix++ {
		if _, err := os.Lstat(rotated); errors.Is(err, os.ErrNotExist) {
			break
		} else if err != nil {
			return nil, fmt.Errorf("inspect rotated log: %w", err)
		}
		rotated = path + "." + now.UTC().Format("20060102T150405.000000000Z") + "." + strconv.Itoa(suffix)
	}
	if err := os.Rename(path, rotated); err != nil {
		reopened, openErr := openLogFile(files.directory, name)
		if openErr != nil {
			return nil, errors.Join(err, openErr)
		}
		return reopened, fmt.Errorf("rotate log file: %w", err)
	}
	reopened, err := openLogFile(files.directory, name)
	if err != nil {
		return nil, err
	}
	files.openedAt[kind] = now
	policy := files.policies[kind]
	if policy.Compress {
		if err := compressRotated(rotated); err != nil {
			return reopened, fmt.Errorf("compress rotated log: %w", err)
		}
	}
	if err := pruneRotated(files.directory, name, policy.Keep, now); err != nil {
		return reopened, fmt.Errorf("prune rotated logs: %w", err)
	}
	return reopened, nil
}

func compressRotated(path string) error {
	input, err := os.Open(path)
	if err != nil {
		return err
	}
	outputPath := path + ".gz"
	output, err := os.OpenFile(outputPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return errors.Join(err, input.Close())
	}
	writer := gzip.NewWriter(output)
	_, copyErr := io.Copy(writer, input)
	closeWriterErr := writer.Close()
	closeOutputErr := output.Close()
	closeInputErr := input.Close()
	if err := errors.Join(copyErr, closeWriterErr, closeOutputErr, closeInputErr); err != nil {
		_ = os.Remove(outputPath)
		return err
	}
	return os.Remove(path)
}

type rotatedFile struct {
	path    string
	modTime time.Time
}

func pruneRotated(directory, name, keep string, now time.Time) error {
	entries, err := os.ReadDir(directory)
	if err != nil {
		return err
	}
	rotated := make([]rotatedFile, 0)
	prefix := name + "."
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), prefix) || entry.IsDir() {
			continue
		}
		path := filepath.Join(directory, entry.Name())
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		rotated = append(rotated, rotatedFile{path: path, modTime: info.ModTime()})
	}
	sort.Slice(rotated, func(i, j int) bool { return rotated[i].modTime.After(rotated[j].modTime) })
	keep = strings.ToLower(strings.TrimSpace(keep))
	if keep == "forever" {
		return nil
	}
	count := -1
	cutoff := time.Time{}
	if keep == "none" {
		count = 0
	} else if number, parseErr := strconv.Atoi(keep); parseErr == nil && number >= 0 {
		count = number
	} else {
		for _, unit := range []struct {
			suffix string
			period time.Duration
		}{{"d", 24 * time.Hour}, {"w", 7 * 24 * time.Hour}, {"m", 30 * 24 * time.Hour}} {
			if strings.HasSuffix(keep, unit.suffix) {
				if number, parseErr := strconv.Atoi(strings.TrimSuffix(keep, unit.suffix)); parseErr == nil && number >= 0 {
					cutoff = now.Add(-time.Duration(number) * unit.period)
				}
				break
			}
		}
	}
	for index, item := range rotated {
		remove := count >= 0 && index >= count || !cutoff.IsZero() && item.modTime.Before(cutoff)
		if remove {
			if err := os.Remove(item.path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
	}
	return nil
}

func (files *Files) format(kind string, entry record) ([]byte, error) {
	format := "text"
	switch kind {
	case "access":
		format = files.settings.Access.Format
	case "server":
		format = files.settings.Server.Format
	case "error":
		format = files.settings.Error.Format
	case "security":
		format = files.settings.Security.Format
	case "debug":
		format = files.settings.Debug.Format
	}
	if format == "json" {
		return json.Marshal(entry)
	}
	if kind == "access" {
		return formatAccess(format, entry, files.settings), nil
	}
	if kind == "security" {
		return formatSecurity(format, entry), nil
	}
	if entry.Time.IsZero() {
		entry.Time = time.Now()
	}
	var line strings.Builder
	fmt.Fprintf(&line, "%s [%s] %s", entry.Time.Format(time.RFC3339), entry.Level, entry.Msg)
	keys := make([]string, 0, len(entry.Fields))
	for key := range entry.Fields {
		if key != "category" {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	for _, key := range keys {
		fmt.Fprintf(&line, " %s=%v", key, entry.Fields[key])
	}
	return []byte(line.String()), nil
}

func formatAccess(format string, entry record, settings config.ServerLogsConfig) []byte {
	fields := entry.Fields
	if _, hasMethod := fields["method"]; !hasMethod {
		if _, hasPath := fields["path"]; !hasPath && entry.Msg != "" {
			return []byte(entry.Msg)
		}
	}
	ip := value(fields, "remote_ip", "-")
	method, path := value(fields, "method", "-"), value(fields, "path", "-")
	status, size := value(fields, "status", "0"), value(fields, "bytes", "0")
	if format == "nginx" {
		return []byte(fmt.Sprintf("%s - - [%s] %q %s %s", ip, entry.Time.Format("02/Jan/2006:15:04:05 -0700"), method+" "+path, status, size))
	}
	if format == "custom" {
		custom := settings.Access.Custom
		if custom == "" {
			custom = settings.Defaults.Custom
		}
		replacements := map[string]string{"time": entry.Time.Format("15:04:05"), "date": entry.Time.Format("2006-01-02"), "datetime": entry.Time.Format(time.RFC3339), "remote_ip": ip, "method": method, "path": path, "query": value(fields, "query", ""), "status": status, "bytes": size, "latency": value(fields, "latency", "0s"), "latency_ms": value(fields, "latency_ms", "0"), "user_agent": value(fields, "user_agent", "-"), "referer": value(fields, "referer", "-"), "request_id": value(fields, "request_id", "-"), "fqdn": value(fields, "fqdn", "-"), "protocol": value(fields, "protocol", "-"), "tls_version": value(fields, "tls_version", "-"), "country": value(fields, "country", "-"), "asn": value(fields, "asn", "-")}
		for name, replacement := range replacements {
			custom = strings.ReplaceAll(custom, "{"+name+"}", replacement)
		}
		return []byte(ascii(custom))
	}
	return []byte(fmt.Sprintf("%s - - [%s] %q %s %s %q %q", ip, entry.Time.Format("02/Jan/2006:15:04:05 -0700"), method+" "+path, status, size, value(fields, "referer", "-"), value(fields, "user_agent", "-")))
}

func formatSecurity(format string, entry record) []byte {
	switch format {
	case "cef":
		return []byte(fmt.Sprintf("CEF:0|usenexus|server|1|%s|%s|5|msg=%s", value(entry.Fields, "event", "security.event"), entry.Level, entry.Msg))
	case "syslog":
		return []byte(fmt.Sprintf("<134>1 %s %s usenexus - - - %s", entry.Time.Format(time.RFC3339), value(entry.Fields, "hostname", "-"), entry.Msg))
	case "json":
		encoded, _ := json.Marshal(entry)
		return encoded
	case "text":
		return []byte(fmt.Sprintf("%s [security] %s", entry.Time.Format(time.RFC3339), entry.Msg))
	default:
		return []byte(fmt.Sprintf("%s [security] %s", entry.Time.Format(time.RFC3339), entry.Msg))
	}
}

func value(fields map[string]any, key, fallback string) string {
	if item, ok := fields[key]; ok {
		return fmt.Sprint(item)
	}
	return fallback
}

func asciiValue(value any) any {
	switch typed := value.(type) {
	case string:
		return ascii(typed)
	case []byte:
		return ascii(string(typed))
	default:
		return value
	}
}

func ascii(value string) string {
	if !utf8.ValidString(value) {
		value = strings.ToValidUTF8(value, "?")
	}
	return strings.Map(func(character rune) rune {
		if character < 32 || character > 126 {
			return '?'
		}
		return character
	}, value)
}
