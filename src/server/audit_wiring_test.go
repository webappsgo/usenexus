package server

import (
	"bufio"
	"encoding/json"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/config"
)

func TestRecordAuditAddsNetworkActorContext(t *testing.T) {
	directory := t.TempDir()
	writer, err := audit.Open(directory, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	app := &App{Config: config.Default(), AuditLog: writer, Logger: logger}
	request := httptest.NewRequest("POST", "/server/auth/login", nil)
	request.RemoteAddr = "192.0.2.15:42000"
	request.Header.Set("User-Agent", "audit-test-agent")
	app.recordAudit(request, audit.Entry{Event: "admin.login_failed", Category: "authentication", Severity: "warn", Actor: audit.Actor{Type: "anonymous"}, Result: "failure"})
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(filepath.Join(directory, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := file.Close(); err != nil {
			t.Errorf("close audit log file: %v", err)
		}
	})
	var entry audit.Entry
	if err := json.NewDecoder(bufio.NewReader(file)).Decode(&entry); err != nil {
		t.Fatal(err)
	}
	if entry.Actor.IP != "192.0.2.15" || entry.Actor.UserAgent != "audit-test-agent" || entry.Source != "web" || entry.Actor.ID != "" {
		t.Fatalf("network actor data = %+v, source=%q", entry.Actor, entry.Source)
	}
}
