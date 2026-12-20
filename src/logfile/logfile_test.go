package logfile

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/config"
)

func TestFileHandlerRoutesRecordsSanitizesASCIIAndProtectsPermissions(t *testing.T) {
	directory := t.TempDir()
	files, err := New(directory, config.Default().Server.Logs)
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(files.Handler(slog.NewTextHandler(io.Discard, nil)))
	logger.LogAttrs(context.Background(), slog.LevelInfo, "127.0.0.1 - - [date] \"GET /safe\" 503 4 \"-\" \"agent\"", slog.String("category", "access"), slog.Int("status", 503))
	logger.LogAttrs(context.Background(), slog.LevelWarn, "security event — café", slog.String("category", "security"))
	logger.LogAttrs(context.Background(), slog.LevelInfo, "application started", slog.String("category", "server"))
	if err := files.Close(); err != nil {
		t.Fatal(err)
	}
	for name, contains := range map[string]string{"access.log": "GET /safe", "error.log": "503", "security.log": "security event ? caf?", "server.log": "application started"} {
		path := filepath.Join(directory, name)
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(data), contains) {
			t.Errorf("%s does not contain %q: %s", name, contains, data)
		}
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Errorf("%s permissions = %v, %v", name, info, err)
		}
	}
	if _, err := os.Stat(filepath.Join(directory, "debug.log")); !os.IsNotExist(err) {
		t.Fatalf("debug log should be disabled by default: %v", err)
	}
}

func TestFileHandlerUsesConfiguredAccessAndErrorFilenames(t *testing.T) {
	directory := t.TempDir()
	settings := config.Default().Server.Logs
	settings.Access.Filename = "http-access.log"
	settings.Error.Filename = "http-error.log"
	files, err := New(directory, settings)
	if err != nil {
		t.Fatal(err)
	}
	if err := files.Handler(slog.NewTextHandler(io.Discard, nil)).Handle(context.Background(), slog.NewRecord(time.Now(), slog.LevelInfo, "request", 0)); err != nil {
		t.Fatal(err)
	}
	if err := files.Close(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"http-access.log", "http-error.log"} {
		if _, err := os.Stat(filepath.Join(directory, name)); err != nil {
			t.Errorf("configured log %s was not created: %v", name, err)
		}
	}
}

func TestFileHandlerHonorsJSONFormat(t *testing.T) {
	directory := t.TempDir()
	settings := config.Default().Server.Logs
	settings.Server.Format = "json"
	files, err := New(directory, settings)
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(files.Handler(slog.NewTextHandler(io.Discard, nil)))
	logger.Info("service ready", "category", "server", "port", 8080)
	if err := files.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(directory, "server.log"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"msg":"service ready"`) || !strings.Contains(string(data), `"port":8080`) {
		t.Fatalf("JSON log record is incomplete: %s", data)
	}
}

func TestFileHandlerRedactsConfiguredSecretsFromMessageAndAttributes(t *testing.T) {
	directory := t.TempDir()
	files, err := NewWithSecrets(directory, config.Default().Server.Logs, []string{"configured-secret"})
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(files.Handler(slog.NewTextHandler(io.Discard, nil)))
	logger.Info("request used configured-secret", "category", "server", "credential", "configured-secret")
	if err := files.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(directory, "server.log"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "configured-secret") || strings.Count(string(data), "[REDACTED]") != 2 {
		t.Fatalf("configured secret was not fully redacted: %s", data)
	}
}

func TestNewRejectsSymlinkLogFile(t *testing.T) {
	directory := t.TempDir()
	target := filepath.Join(t.TempDir(), "outside.log")
	if err := os.WriteFile(target, []byte("outside"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(directory, "access.log")); err != nil {
		t.Fatal(err)
	}
	if _, err := New(directory, config.Default().Server.Logs); err == nil {
		t.Fatal("symlink log file was accepted")
	}
}

func TestFileHandlerRotatesCompressesAndRetainsArchives(t *testing.T) {
	directory := t.TempDir()
	settings := config.Default().Server.Logs
	settings.Server.Rotate = "1MB"
	settings.Server.Keep = "1"
	settings.Defaults.Compress = true
	files, err := New(directory, settings)
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(files.Handler(slog.NewTextHandler(io.Discard, nil)))
	logger.Info(strings.Repeat("x", 1024*1024+32), "category", "server")
	logger.Info("after rotation", "category", "server")
	if err := files.Close(); err != nil {
		t.Fatal(err)
	}
	archives, err := filepath.Glob(filepath.Join(directory, "server.log.*.gz"))
	if err != nil || len(archives) != 1 {
		t.Fatalf("compressed server archives = %v, %v", archives, err)
	}
	active, err := os.ReadFile(filepath.Join(directory, "server.log"))
	if err != nil || !strings.Contains(string(active), "after rotation") {
		t.Fatalf("active log after rotation = %q, %v", active, err)
	}
	info, err := os.Stat(archives[0])
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("rotated archive permissions = %v, %v", info, err)
	}
}

func TestReopenWritesToRotatedLogPath(t *testing.T) {
	directory := t.TempDir()
	files, err := New(directory, config.Default().Server.Logs)
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(files.Handler(slog.NewTextHandler(io.Discard, nil)))
	logger.Info("before external rotation", "category", "server")
	activePath := filepath.Join(directory, "server.log")
	rotatedPath := filepath.Join(directory, "server.log.1")
	if err := os.Rename(activePath, rotatedPath); err != nil {
		t.Fatal(err)
	}
	if err := files.Reopen(); err != nil {
		t.Fatal(err)
	}
	logger.Info("after external rotation", "category", "server")
	if err := files.Close(); err != nil {
		t.Fatal(err)
	}
	rotated, err := os.ReadFile(rotatedPath)
	if err != nil {
		t.Fatal(err)
	}
	active, err := os.ReadFile(activePath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rotated), "before external rotation") || strings.Contains(string(rotated), "after external rotation") {
		t.Fatalf("rotated log contents = %q", rotated)
	}
	if !strings.Contains(string(active), "after external rotation") {
		t.Fatalf("reopened log contents = %q", active)
	}
}

func TestWriteEventRedactsSecretsAndRoutesStructuredErrors(t *testing.T) {
	directory := t.TempDir()
	settings := config.Default().Server.Logs
	settings.Server.Format, settings.Error.Format = "json", "json"
	files, err := NewWithSecrets(directory, settings, []string{"private-value"})
	if err != nil {
		t.Fatal(err)
	}
	if err := files.WriteEvent("error", "error", "request failed with private-value", time.Time{}, map[string]any{"credential": "private-value"}); err != nil {
		t.Fatal(err)
	}
	if err := files.Close(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"server.log", "error.log"} {
		data, err := os.ReadFile(filepath.Join(directory, name))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), "private-value") || !strings.Contains(string(data), "[REDACTED]") || !strings.Contains(string(data), `"category":"error"`) {
			t.Errorf("%s did not route and redact structured event: %s", name, data)
		}
	}
}

func TestFileHandlerWithAttrsAndGroupPreservesGroupedFields(t *testing.T) {
	directory := t.TempDir()
	settings := config.Default().Server.Logs
	settings.Server.Format = "json"
	files, err := New(directory, settings)
	if err != nil {
		t.Fatal(err)
	}
	handler := files.Handler(slog.NewTextHandler(io.Discard, nil)).WithAttrs([]slog.Attr{slog.String("category", "server")}).WithGroup("request")
	slog.New(handler).Info("request recorded", slog.String("path", "/server/healthz"))
	if err := files.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(directory, "server.log"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"request.path":"/server/healthz"`) {
		t.Fatalf("grouped log field missing: %s", data)
	}
}
