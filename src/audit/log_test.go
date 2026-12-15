package audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAppendCreatesHashChainedJSONLAndMasksSensitiveValues(t *testing.T) {
	directory := t.TempDir()
	writer, err := Open(directory, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	entry := Entry{
		Event: "user.login", Category: "authentication", Severity: "info",
		Actor: Actor{Type: "user", ID: "user-1"}, Result: "success",
		Details: map[string]any{"email": "jane@example.test", "access_token": "secret-value"},
	}
	if err := writer.Append(context.Background(), entry); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(directory, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSuffix(string(data), "\n")
	var recorded Entry
	if err := json.Unmarshal([]byte(line), &recorded); err != nil {
		t.Fatal(err)
	}
	if recorded.Prev != zeroHash || !strings.HasPrefix(recorded.ID, "audit_") || len(recorded.ID) != len("audit_")+26 {
		t.Fatalf("entry identity and first hash = %q / %q", recorded.ID, recorded.Prev)
	}
	if !strings.Contains(line, "j***@e******.t***") || strings.Contains(line, "secret-value") {
		t.Fatalf("sensitive audit details were not masked: %s", line)
	}
	info, err := os.Stat(filepath.Join(directory, "audit.log"))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("user-mode audit log mode = %v, %v", info, err)
	}
}

func TestDailyRotationAnchorsPreviousFile(t *testing.T) {
	directory := t.TempDir()
	writer, err := Open(directory, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	old := time.Now().UTC().Add(-24 * time.Hour).Format(time.RFC3339Nano)
	if err := writer.Append(context.Background(), Entry{Time: old, Event: "server.started", Category: "server", Severity: "info", Actor: Actor{Type: "system"}, Result: "success"}); err != nil {
		t.Fatal(err)
	}
	if err := writer.Append(context.Background(), Entry{Event: "server.started", Category: "server", Severity: "info", Actor: Actor{Type: "system"}, Result: "success"}); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	anchor, err := os.ReadFile(filepath.Join(directory, "audit.anchor"))
	if err != nil {
		t.Fatal(err)
	}
	logData, err := os.ReadFile(filepath.Join(directory, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	var current Entry
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(logData))), &current); err != nil {
		t.Fatal(err)
	}
	if current.Prev != strings.TrimSpace(string(anchor)) {
		t.Fatalf("new file prev = %q, anchor = %q", current.Prev, strings.TrimSpace(string(anchor)))
	}
	if info, err := os.Stat(filepath.Join(directory, "audit.anchor")); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("anchor mode = %v, %v", info, err)
	}
}

func TestOpenReportsCorruptedChainWithoutEntryContents(t *testing.T) {
	directory := t.TempDir()
	writer, err := Open(directory, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for index := 0; index < 2; index++ {
		if err := writer.Append(context.Background(), Entry{Event: "server.started", Category: "server", Severity: "info", Actor: Actor{Type: "system"}, Result: "success", Details: map[string]any{"marker": "private-entry-content"}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "audit.log")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	data = []byte(strings.Replace(string(data), "private-entry-content", "changed-entry-content", 1))
	if err := os.WriteFile(path, data, 0640); err != nil {
		t.Fatal(err)
	}
	var reported IntegrityIssue
	writer, err = Open(directory, nil, func(issue IntegrityIssue) { reported = issue })
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := writer.Close(); err != nil {
			t.Errorf("close audit writer: %v", err)
		}
	}()
	if reported.Reason != "chain_mismatch" || reported.File != "audit.log" || reported.Line != 2 {
		t.Fatalf("integrity report = %+v", reported)
	}
	data, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 3 || !strings.Contains(lines[2], "security.audit_chain_broken") || strings.Contains(lines[2], "changed-entry-content") {
		t.Fatalf("integrity report leaked entry contents or was not appended: %s", data)
	}
}

func TestMissingAnchorIsReportedOnceWithSpecificReason(t *testing.T) {
	directory := t.TempDir()
	writer, err := Open(directory, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	old := time.Now().UTC().AddDate(0, 0, -2)
	for _, timestamp := range []string{old.Format(time.RFC3339Nano), ""} {
		if err := writer.Append(context.Background(), Entry{Time: timestamp, Event: "server.started", Category: "server", Severity: "info", Actor: Actor{Type: "system"}, Result: "success"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(directory, "audit.anchor")); err != nil {
		t.Fatal(err)
	}
	var issue IntegrityIssue
	writer, err = Open(directory, nil, func(found IntegrityIssue) { issue = found })
	if err != nil {
		t.Fatal(err)
	}
	if issue.Reason != "anchor_missing" || issue.Line != 1 {
		if err := writer.Close(); err != nil {
			t.Fatalf("missing anchor issue = %+v; close audit writer: %v", issue, err)
		}
		t.Fatalf("missing anchor issue = %+v", issue)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	var repeated IntegrityIssue
	writer, err = Open(directory, nil, func(found IntegrityIssue) { repeated = found })
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := writer.Close(); err != nil {
			t.Errorf("close audit writer: %v", err)
		}
	}()
	if repeated.Reason != "" {
		t.Fatalf("missing-anchor event was reported again: %+v", repeated)
	}
}
