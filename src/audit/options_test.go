package audit

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestDisabledAuditDoesNotCreateRuntimeFiles(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "logs")
	options := DefaultOptions()
	options.Enabled = false
	writer, err := OpenWithOptions(directory, options, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.Append(context.Background(), Entry{Event: "admin.login", Category: "authentication", Severity: "info", Result: "success"}); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(directory); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("disabled audit created log directory: %v", err)
	}
}

func TestConfiguredSecretsAreRedactedFromAuditFieldsAndMessages(t *testing.T) {
	directory := t.TempDir()
	options := DefaultOptions()
	options.Secrets = []string{"configured-secret"}
	writer, err := OpenWithOptions(directory, options, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.Append(context.Background(), Entry{Event: "admin.configured-secret", Category: "security", Severity: "info", Actor: Actor{Type: "system", UserAgent: "configured-secret"}, Result: "success", Details: map[string]any{"message": "found configured-secret", "nested": []any{"configured-secret"}}}); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(directory, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "configured-secret") || strings.Count(string(data), "[redacted]") < 4 {
		t.Fatalf("configured secret was not fully redacted: %s", data)
	}
}

func TestAuditPermissionsUsePrivateFallbackWithoutConfiguredSystemGroup(t *testing.T) {
	for _, test := range []struct {
		name      string
		system    bool
		group     string
		directory os.FileMode
		file      os.FileMode
	}{
		{name: "system", system: true, directory: 0755, file: 0600},
		{name: "user ignores group", group: "unused", directory: 0700, file: 0600},
	} {
		t.Run(test.name, func(t *testing.T) {
			directory := filepath.Join(t.TempDir(), "logs")
			options := DefaultOptions()
			options.SystemMode = test.system
			options.Group = test.group
			writer, err := OpenWithOptions(directory, options, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := writer.Close(); err != nil {
				t.Fatal(err)
			}
			directoryInfo, err := os.Stat(directory)
			if err != nil || directoryInfo.Mode().Perm() != test.directory {
				t.Fatalf("audit directory mode = %v, %v; want %o", directoryInfo, err, test.directory)
			}
			fileInfo, err := os.Stat(filepath.Join(directory, "audit.log"))
			if err != nil || fileInfo.Mode().Perm() != test.file {
				t.Fatalf("audit file mode = %v, %v; want %o", fileInfo, err, test.file)
			}
		})
	}
}

func TestAuditPermissionsUseConfiguredExistingSystemGroup(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows audit ACL behavior is unspecified")
	}
	current, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	group, err := user.LookupGroupId(current.Gid)
	if err != nil {
		t.Skipf("look up current primary group: %v", err)
	}
	directoryMode, fileMode, groupID := auditPermissions(t.TempDir(), true, group.Name)
	if directoryMode.Perm() != 0750 || directoryMode&os.ModeSetgid == 0 || fileMode.Perm() != 0640 || groupID < 0 {
		t.Fatalf("configured group permission selection = directory %v, file %v, group %d", directoryMode, fileMode, groupID)
	}
	directory := filepath.Join(t.TempDir(), "logs")
	options := DefaultOptions()
	options.SystemMode = true
	options.Group = group.Name
	writer, err := OpenWithOptions(directory, options, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	directoryInfo, err := os.Stat(directory)
	if err != nil || directoryInfo.Mode().Perm() != 0750 {
		t.Fatalf("group audit directory mode = %v (%#o, perms %#o), %v", directoryInfo, directoryInfo.Mode(), directoryInfo.Mode().Perm(), err)
	}
	fileInfo, err := os.Stat(filepath.Join(directory, options.Filename))
	if err != nil || fileInfo.Mode().Perm() != 0640 {
		t.Fatalf("group audit file mode = %v, %v", fileInfo, err)
	}
}

func TestApplyGroupAcceptsExistingGroupOwnership(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	if err := os.WriteFile(path, []byte(""), 0600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	owner := reflect.ValueOf(info.Sys())
	if owner.IsValid() && owner.Kind() == reflect.Pointer {
		owner = owner.Elem()
	}
	if !owner.IsValid() || owner.Kind() != reflect.Struct {
		t.Skip("filesystem metadata does not expose a numeric group ID")
	}
	group := owner.FieldByName("Gid")
	if !group.IsValid() {
		t.Skip("filesystem metadata does not expose a numeric group ID")
	}
	var groupID int64
	switch group.Kind() {
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		groupID = int64(group.Uint())
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		groupID = group.Int()
	default:
		t.Skip("filesystem group ID is not numeric")
	}
	if groupID < 0 || int64(int(groupID)) != groupID {
		t.Skip("filesystem group ID does not fit in int")
	}
	if err := applyGroup(path, int(groupID)); err != nil {
		t.Fatalf("applyGroup rejected existing group ownership: %v", err)
	}
}

func TestEventCategoryAndTokenUsageConfiguration(t *testing.T) {
	directory := t.TempDir()
	options := DefaultOptions()
	options.Events["authentication"] = false
	options.Events["token_usage"] = false
	writer, err := OpenWithOptions(directory, options, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := writer.Close(); err != nil {
			t.Errorf("close audit writer: %v", err)
		}
	}()
	for _, event := range []Entry{
		{Event: "admin.login", Category: "authentication", Severity: "info", Result: "success"},
		{Event: "token.used", Category: "tokens", Severity: "info", Result: "success"},
		{Event: "server.started", Category: "server", Severity: "info", Actor: Actor{Type: "system"}, Result: "success"},
	} {
		if err := writer.Append(context.Background(), event); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(filepath.Join(directory, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "admin.login") || strings.Contains(string(data), "token.used") || !strings.Contains(string(data), "server.started") {
		t.Fatalf("event filtering did not honor configuration: %s", data)
	}
}

func TestSanitizeEntryHonorsUsernameAndUserAgentOptions(t *testing.T) {
	entry := Entry{Actor: Actor{Type: "admin", ID: "alice", IP: "192.0.2.4", UserAgent: "agent@example.test"}, Target: map[string]any{"type": "token", "id": "token_abcdefgh123456"}, Details: map[string]any{"attempted_username": "alice", "email": "alice@example.test"}}
	clean := SanitizeEntryWithOptions(entry, true, false)
	if clean.Actor.ID != "a****" || clean.Actor.UserAgent != "" {
		t.Fatalf("actor options not applied: %+v", clean.Actor)
	}
	if clean.Details["attempted_username"] != "a****" || clean.Details["email"] != "a****@e******.t***" || clean.Target["id"] != "token_abcdefgh..." {
		t.Fatalf("entry was not safely masked: %+v", clean)
	}
}

func TestSanitizeEntryRedactsCreditCardNumbers(t *testing.T) {
	entry := SanitizeEntry(Entry{Details: map[string]any{"note": "card 4111 1111 1111 1111"}})
	if entry.Details["note"] != "card [redacted]" {
		t.Fatalf("credit card value was not redacted: %#v", entry.Details["note"])
	}
}

func TestMirrorFailureIsAppendedOnceWithoutBlockingEvent(t *testing.T) {
	directory := t.TempDir()
	options := DefaultOptions()
	mirrorCalls := 0
	writer, err := OpenWithOptions(directory, options, func(context.Context, Entry) error { mirrorCalls++; return errors.New("database unavailable") }, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.Append(context.Background(), Entry{Event: "admin.login", Category: "authentication", Severity: "info", Actor: Actor{Type: "admin", ID: "admin-1"}, Result: "success"}); err != nil {
		t.Fatalf("mirror failure blocked append: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if mirrorCalls != 1 {
		t.Fatalf("mirror called %d times", mirrorCalls)
	}
	data, err := os.ReadFile(filepath.Join(directory, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected event plus one mirror failure event, got %d lines", len(lines))
	}
	var failed Entry
	if err := json.Unmarshal([]byte(lines[1]), &failed); err != nil || failed.Event != "audit.mirror_failed" {
		t.Fatalf("mirror failure event = %+v, err=%v", failed, err)
	}
	if strings.Contains(string(data), "database unavailable") {
		t.Fatal("database error details leaked into the audit log")
	}
}

func TestConfiguredRotationCompressesAndRetainsArchive(t *testing.T) {
	directory := t.TempDir()
	options := DefaultOptions()
	options.Keep = "forever"
	options.Compress = true
	writer, err := OpenWithOptions(directory, options, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	old := time.Now().UTC().AddDate(0, 0, -2)
	if err := writer.Append(context.Background(), Entry{Time: old.Format(time.RFC3339Nano), Event: "server.started", Category: "server", Severity: "info", Actor: Actor{Type: "system"}, Result: "success"}); err != nil {
		t.Fatal(err)
	}
	if err := writer.Append(context.Background(), Entry{Event: "server.started", Category: "server", Severity: "info", Actor: Actor{Type: "system"}, Result: "success"}); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	archives, err := filepath.Glob(filepath.Join(directory, "audit.log.*.gz"))
	if err != nil || len(archives) == 0 {
		t.Fatalf("compressed archive missing: %v, %v", archives, err)
	}
	archive, err := os.Open(archives[0])
	if err != nil {
		t.Fatal(err)
	}
	reader, err := gzip.NewReader(archive)
	if err != nil {
		if closeErr := archive.Close(); closeErr != nil {
			t.Fatalf("open compressed archive: %v; close archive: %v", err, closeErr)
		}
		t.Fatal(err)
	}
	if _, err := io.Copy(io.Discard, reader); err != nil {
		t.Fatal(err)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestRetentionPrunesByCountAndAge(t *testing.T) {
	directory := t.TempDir()
	now := time.Now().UTC()
	oldPath := filepath.Join(directory, "audit.log.2026-01-01")
	newPath := filepath.Join(directory, "audit.log.2026-01-02")
	for _, item := range []struct {
		path     string
		modified time.Time
	}{{oldPath, now.Add(-48 * time.Hour)}, {newPath, now.Add(-time.Hour)}} {
		if err := os.WriteFile(item.path, []byte("archive"), 0640); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(item.path, item.modified, item.modified); err != nil {
			t.Fatal(err)
		}
	}
	writer := &Writer{dir: directory, path: filepath.Join(directory, "audit.log"), options: Options{Keep: "1"}}
	if err := writer.pruneArchives(now); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(oldPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("old count archive remained: %v", err)
	}
	if _, err := os.Stat(newPath); err != nil {
		t.Fatalf("new count archive removed: %v", err)
	}
	writer.options.Keep = "1d"
	expiredPath := filepath.Join(directory, "audit.log.expired")
	if err := os.WriteFile(expiredPath, []byte("archive"), 0640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(expiredPath, now.Add(-48*time.Hour), now.Add(-48*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := writer.pruneArchives(now); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(expiredPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expired archive remained: %v", err)
	}
	if _, err := os.Stat(newPath); err != nil {
		t.Fatalf("recent archive expired: %v", err)
	}
}

func TestConfiguredFilenameUsesMatchingPendingRotation(t *testing.T) {
	directory := t.TempDir()
	options := DefaultOptions()
	options.Filename = "security-audit.jsonl"
	options.Rotate = "daily"
	options.Keep = "none"
	writer, err := OpenWithOptions(directory, options, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	old := time.Now().UTC().AddDate(0, 0, -2)
	if err := writer.Append(context.Background(), Entry{Time: old.Format(time.RFC3339Nano), Event: "server.started", Category: "server", Severity: "info", Actor: Actor{Type: "system"}, Result: "success"}); err != nil {
		t.Fatal(err)
	}
	if err := writer.Append(context.Background(), Entry{Event: "server.started", Category: "server", Severity: "info", Actor: Actor{Type: "system"}, Result: "success"}); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(directory, "security-audit.jsonl.pending")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("configured pending file remains: %v", err)
	}
	if _, err := os.Stat(filepath.Join(directory, "audit.log")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("default filename was unexpectedly created")
	}
}
